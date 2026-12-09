<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Storage;

use InvalidArgumentException;
use PDO;

/**
 * The two tables of the PDO stores, for applications without a migration tool. Laravel applications
 * use the package migrations instead; both describe the same columns.
 *
 * Run {@see statements()} and then {@see upgrade()}: the first creates missing tables, the second
 * adds the columns that later versions introduced to a table created by an earlier version.
 */
final class Schema
{
    /** COSE identifiers are small negative integers (-7, -257, -49). */
    private const ALGORITHM_TYPE = ['mysql' => 'INT', 'sqlite' => 'INTEGER'];

    /**
     * `CREATE TABLE IF NOT EXISTS` statements, safe to run again.
     *
     * @param  'mysql'|'sqlite'  $driver  `mysql` also covers MariaDB.
     * @return list<string>
     */
    public static function statements(string $driver, string $passkeys = 'passkeys', string $challenges = 'passkey_challenges'): array
    {
        self::checkTableNames($passkeys, $challenges);
        [$counter, $flag, $suffix] = match ($driver) {
            'mysql' => ['BIGINT UNSIGNED', 'TINYINT(1)', ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'],
            'sqlite' => ['INTEGER', 'INTEGER', ''],
            default => throw new InvalidArgumentException("Unsupported driver '{$driver}'."),
        };
        $algorithm = self::ALGORITHM_TYPE[$driver];
        // MySQL has no CREATE INDEX IF NOT EXISTS, so there the index is part of the table.
        $inline = $driver === 'mysql';
        $userIndex = $inline ? ",\n                INDEX {$passkeys}_user_id_index (user_id)" : '';
        $expiryIndex = $inline ? ",\n                INDEX {$challenges}_expires_at_index (expires_at)" : '';

        $statements = [
            "CREATE TABLE IF NOT EXISTS {$passkeys} (
                credential_hash CHAR(64) NOT NULL PRIMARY KEY,
                credential_id TEXT NOT NULL,
                user_id VARCHAR(191) NOT NULL,
                user_handle VARCHAR(86) NOT NULL,
                public_key TEXT NOT NULL,
                counter {$counter} NOT NULL DEFAULT 0,
                transports VARCHAR(255) NOT NULL,
                aaguid CHAR(36) NOT NULL,
                backup_eligible {$flag} NOT NULL DEFAULT 0,
                backed_up {$flag} NOT NULL DEFAULT 0,
                attestation_type VARCHAR(32) NOT NULL,
                name VARCHAR(100) NOT NULL,
                created_at DATETIME NOT NULL,
                last_used_at DATETIME NULL,
                algorithm {$algorithm} NULL{$userIndex}
            ){$suffix}",
            "CREATE TABLE IF NOT EXISTS {$challenges} (
                key_hash CHAR(64) NOT NULL PRIMARY KEY,
                payload TEXT NOT NULL,
                expires_at BIGINT NOT NULL{$expiryIndex}
            ){$suffix}",
        ];

        if (! $inline) {
            $statements[] = "CREATE INDEX IF NOT EXISTS {$passkeys}_user_id_index ON {$passkeys} (user_id)";
            $statements[] = "CREATE INDEX IF NOT EXISTS {$challenges}_expires_at_index ON {$challenges} (expires_at)";
        }

        return $statements;
    }

    /**
     * Brings a passkey table created by an earlier version up to date and returns the statements it
     * ran (none when the table is current). Safe to run again. Existing rows keep NULL in a new
     * column: for `algorithm` that means "not recorded", never a guessed value.
     *
     * @param  'mysql'|'sqlite'  $driver  `mysql` also covers MariaDB.
     * @return list<string>
     */
    public static function upgrade(PDO $pdo, string $driver, string $passkeys = 'passkeys'): array
    {
        self::checkTableNames($passkeys);
        $columns = match ($driver) {
            'mysql' => $pdo->query("SHOW COLUMNS FROM {$passkeys}"),
            'sqlite' => $pdo->query("PRAGMA table_info({$passkeys})"),
            default => throw new InvalidArgumentException("Unsupported driver '{$driver}'."),
        };
        $names = [];
        foreach ($columns === false ? [] : $columns->fetchAll(PDO::FETCH_ASSOC) as $column) {
            $names[] = strtolower((string) ($column['Field'] ?? $column['name'] ?? ''));
        }
        if ($names === []) {
            throw new InvalidArgumentException("The table '{$passkeys}' does not exist; run Schema::statements() first.");
        }
        $ran = [];
        if (! in_array('algorithm', $names, true)) {
            $ran[] = "ALTER TABLE {$passkeys} ADD COLUMN algorithm ".self::ALGORITHM_TYPE[$driver].' NULL';
        }
        foreach ($ran as $statement) {
            $pdo->exec($statement);
        }

        return $ran;
    }

    private static function checkTableNames(string ...$tables): void
    {
        foreach ($tables as $table) {
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $table) !== 1) {
                throw new InvalidArgumentException('A table name may hold only letters, digits and underscores.');
            }
        }
    }
}
