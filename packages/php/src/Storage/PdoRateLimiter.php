<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Storage;

use Closure;
use InvalidArgumentException;
use Jw1980\Passkey\Firebase\Http\RetryAfterRateLimiter;
use PDO;
use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;

/**
 * Fixed-window rate limiter on a PDO table (MySQL, MariaDB, SQLite). Keys are stored hashed, so the
 * table holds no IP addresses. Create the table with {@see statements()}.
 *
 * The `window_start` column holds the **end** of the window, so that the clean-up can remove exactly
 * what is over, whatever the length, without another column; the length is part of the key's hash.
 */
final class PdoRateLimiter implements RetryAfterRateLimiter
{
    use PdoConnection;

    private readonly ClockInterface $clock;

    /** @param PDO|Closure(): PDO $pdo */
    public function __construct(PDO|Closure $pdo, string $table = 'passkey_rate_limits', ?ClockInterface $clock = null)
    {
        $this->connect($pdo, $table);
        $this->clock = $clock ?? new NativeClock;
    }

    /**
     * @param  'mysql'|'sqlite'  $driver
     * @return list<string>
     */
    public static function statements(string $driver, string $table = 'passkey_rate_limits'): array
    {
        self::checkName($table);
        $suffix = match ($driver) {
            'mysql' => ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci',
            'sqlite' => '',
            default => throw new InvalidArgumentException("Unsupported driver '{$driver}'."),
        };

        return ["CREATE TABLE IF NOT EXISTS {$table} (
            key_hash CHAR(64) NOT NULL,
            window_start BIGINT NOT NULL,
            hits INTEGER NOT NULL,
            PRIMARY KEY (key_hash, window_start)
        ){$suffix}"];
    }

    public function attempt(string $key, int $limit, int $windowSeconds): bool
    {
        if ($limit < 1 || $windowSeconds < 1) {
            return false;
        }
        $now = $this->clock->now()->getTimestamp();
        [$hash, $window] = self::row($key, $windowSeconds, $now);
        $pdo = $this->pdo();

        $update = $pdo->prepare("UPDATE {$this->table} SET hits = hits + 1 WHERE key_hash = ? AND window_start = ? AND hits < ?");
        $update->execute([$hash, $window, $limit]);
        if ($update->rowCount() === 1) {
            return true;
        }
        try {
            $pdo->prepare("INSERT INTO {$this->table} (key_hash, window_start, hits) VALUES (?, ?, 1)")->execute([$hash, $window]);
        } catch (\PDOException $failure) {
            // SQLSTATE 23000: the row exists, so the limit is reached (or another request just
            // created it). Anything else is a real database fault and is not hidden as a 429.
            if ($failure->getCode() !== '23000') {
                throw $failure;
            }

            return false;
        }
        // Old windows are useless; remove some of them now and then.
        if (random_int(1, 50) === 1) {
            // Only windows that ended; a minute of margin for servers whose clocks differ. The table
            // therefore stays about as small as the live windows, and the scan stays cheap.
            $pdo->prepare("DELETE FROM {$this->table} WHERE window_start < ?")->execute([$now - 60]);
        }

        return true;
    }

    public function retryAfter(string $key, int $limit, int $windowSeconds): int
    {
        if ($limit < 1 || $windowSeconds < 1) {
            return 0;
        }
        $now = $this->clock->now()->getTimestamp();
        [$hash, $window] = self::row($key, $windowSeconds, $now);
        $query = $this->pdo()->prepare("SELECT hits FROM {$this->table} WHERE key_hash = ? AND window_start = ?");
        $query->execute([$hash, $window]);

        return (int) $query->fetchColumn() >= $limit ? $window - $now : 0;
    }

    /** @return array{string, int} the hash and the end of the current window */
    private static function row(string $key, int $windowSeconds, int $now): array
    {
        return [hash('sha256', $windowSeconds.':'.$key), (intdiv($now, $windowSeconds) + 1) * $windowSeconds];
    }

    private static function checkName(string $table): void
    {
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $table) !== 1) {
            throw new InvalidArgumentException('A table name may hold only letters, digits and underscores.');
        }
    }
}
