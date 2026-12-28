<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Unit;

use DateTimeImmutable;
use InvalidArgumentException;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\Storage\PdoChallengeStore;
use Jw1980\Passkey\Storage\PdoCredentialStore;
use Jw1980\Passkey\Storage\PdoRateLimiter;
use Jw1980\Passkey\Storage\Schema;
use Jw1980\Passkey\StoredPasskey;
use Jw1980\Passkey\Tests\Support\Fixture;
use LogicException;
use PDO;
use PHPUnit\Framework\TestCase;

final class PdoStoresTest extends TestCase
{
    private Fixture $fixture;

    protected function setUp(): void
    {
        $this->fixture = new Fixture;
    }

    private function passkey(string $credentialId, string $userId = 'user-1', string $created = '2026-11-20 10:00:00', ?int $algorithm = null): StoredPasskey
    {
        return new StoredPasskey(
            $credentialId, $userId, str_repeat("\x02", 32), "\xa5binary\x00key", 0, ['usb'],
            '00000000-0000-0000-0000-000000000000', false, false, 'none', 'Key', new DateTimeImmutable($created.' UTC'), null,
            $algorithm,
        );
    }

    public function test_a_passkey_round_trips_with_binary_values(): void
    {
        $id = "\x00\xff".random_bytes(1021); // The longest credential ID WebAuthn allows.
        $this->fixture->credentials->add($this->passkey($id));

        $found = $this->fixture->credentials->find($id);
        self::assertEquals($this->passkey($id), $found);
        self::assertNull($this->fixture->credentials->find('other'));
    }

    public function test_a_duplicate_credential_is_refused(): void
    {
        $this->fixture->credentials->add($this->passkey('same'));

        try {
            $this->fixture->credentials->add($this->passkey('same', 'user-2'));
            self::fail('Expected a refusal.');
        } catch (PasskeyException $refusal) {
            self::assertSame(PasskeyException::ALREADY_REGISTERED, $refusal->errorCode);
        }
        self::assertSame(0, $this->fixture->credentials->countForUser('user-2'));
    }

    public function test_passkeys_are_listed_per_account_oldest_first(): void
    {
        $this->fixture->credentials->add($this->passkey('newer', created: '2026-11-20 12:00:00'));
        $this->fixture->credentials->add($this->passkey('older', created: '2026-11-19 12:00:00'));
        $this->fixture->credentials->add($this->passkey('theirs', 'user-2'));

        $ids = array_map(static fn (StoredPasskey $p): string => $p->credentialId, $this->fixture->credentials->forUser('user-1'));
        self::assertSame(['older', 'newer'], $ids);
        self::assertSame(2, $this->fixture->credentials->countForUser('user-1'));
        self::assertSame(1, $this->fixture->credentials->countForUser('user-2'));
    }

    public function test_the_counter_never_goes_down(): void
    {
        $this->fixture->credentials->add($this->passkey('key'));
        $this->fixture->credentials->recordUse('key', 7, true, new DateTimeImmutable('2026-11-21 08:00:00 UTC'));
        $this->fixture->credentials->recordUse('key', 5, false, new DateTimeImmutable('2026-11-21 09:00:00+01:00'));

        $found = $this->fixture->credentials->find('key');
        self::assertSame(7, $found?->counter);
        self::assertFalse($found->backedUp);
        self::assertSame('2026-11-21T08:00:00Z', $found->toSummary()['lastUsedAt']);
    }

    public function test_rename_and_delete_need_the_owner(): void
    {
        $this->fixture->credentials->add($this->passkey('key'));

        self::assertFalse($this->fixture->credentials->rename('user-2', 'key', 'Stolen'));
        self::assertFalse($this->fixture->credentials->delete('user-2', 'key'));
        self::assertSame('Key', $this->fixture->credentials->find('key')?->name);

        self::assertTrue($this->fixture->credentials->rename('user-1', 'key', 'Renamed'));
        self::assertSame('Renamed', $this->fixture->credentials->find('key')?->name);
        self::assertTrue($this->fixture->credentials->delete('user-1', 'key'));
        self::assertFalse($this->fixture->credentials->delete('user-1', 'key'));
    }

    public function test_a_challenge_is_returned_once(): void
    {
        $this->fixture->challenges->put('key', 'payload', 60);

        self::assertNull($this->fixture->challenges->pull('other'));
        self::assertSame('payload', $this->fixture->challenges->pull('key'));
        self::assertNull($this->fixture->challenges->pull('key'));
    }

    public function test_a_challenge_expires_and_expired_rows_are_cleared(): void
    {
        $this->fixture->challenges->put('old', 'payload', 60);
        $this->fixture->clock->sleep(59);
        $this->fixture->challenges->put('fresh', 'payload', 60);
        self::assertSame(2, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());

        $this->fixture->clock->sleep(1);
        self::assertNull($this->fixture->challenges->pull('old'));

        $this->fixture->challenges->put('old-2', 'payload', 1);
        $this->fixture->clock->sleep(120);
        $this->fixture->challenges->put('newest', 'payload', 60);
        self::assertSame(1, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());
    }

    public function test_the_store_never_holds_the_key_itself(): void
    {
        $this->fixture->challenges->put('secret-ceremony-id', 'payload', 60);

        $rows = $this->fixture->pdo->query('SELECT key_hash FROM passkey_challenges')->fetchAll(PDO::FETCH_COLUMN);
        self::assertSame([hash('sha256', 'secret-ceremony-id')], $rows);
    }

    public function test_the_connection_may_be_resolved_lazily(): void
    {
        $calls = 0;
        $store = new PdoCredentialStore(function () use (&$calls): PDO {
            $calls++;

            return $this->fixture->pdo;
        });
        self::assertSame(0, $calls);
        self::assertSame(0, $store->countForUser('user-1'));
        self::assertSame(1, $calls);
    }

    public function test_unsafe_table_names_and_silent_connections_are_refused(): void
    {
        foreach (['passkeys; DROP TABLE users', 'pass keys', '', '1table'] as $table) {
            try {
                new PdoCredentialStore($this->fixture->pdo, $table);
                self::fail("'{$table}' must be refused.");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(InvalidArgumentException::class);
        Schema::statements('sqlite', 'bad name');
    }

    public function test_a_connection_that_hides_errors_is_refused(): void
    {
        $silent = new PDO('sqlite::memory:', options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);

        $this->expectException(LogicException::class);
        (new PdoChallengeStore($silent))->pull('key');
    }

    public function test_only_known_drivers_have_a_schema(): void
    {
        self::assertCount(2, Schema::statements('mysql'));
        self::assertCount(4, Schema::statements('sqlite', 'my_passkeys', 'my_challenges'));
        $this->expectException(InvalidArgumentException::class);
        Schema::statements('pgsql');
    }

    public function test_the_algorithm_is_stored_and_counted(): void
    {
        $store = $this->fixture->credentials;
        self::assertSame([], $store->countByAlgorithm());

        $store->add($this->passkey('a', algorithm: -7));
        $store->add($this->passkey('b', 'user-2', algorithm: -7));
        $store->add($this->passkey('c', 'user-3', algorithm: -257));
        $store->add($this->passkey('d', 'user-4', algorithm: -49));

        self::assertSame(-49, $store->find('d')?->algorithm);
        self::assertSame(-257, $store->forUser('user-3')[0]->algorithm);
        self::assertSame([-257 => 1, -49 => 1, -7 => 2], $store->countByAlgorithm());

        $store->add($this->passkey('e', 'user-5'));
        self::assertNull($store->find('e')?->algorithm);
        self::assertSame([-257 => 1, -49 => 1, -7 => 2, 'unknown' => 1], $store->countByAlgorithm());

        $store->delete('user-4', 'd');
        self::assertSame([-257 => 1, -7 => 2, 'unknown' => 1], $store->countByAlgorithm());
    }

    public function test_the_upgrade_adds_the_algorithm_column_to_a_table_of_an_earlier_version(): void
    {
        if (is_string(getenv('PASSKEY_TEST_DSN')) && getenv('PASSKEY_TEST_DSN') !== '') {
            $pdo = $this->fixture->pdo;
            $driver = 'mysql';
            $pdo->exec('DROP TABLE IF EXISTS old_passkeys');
        } else {
            $pdo = new PDO('sqlite::memory:');
            $driver = 'sqlite';
        }
        // The passkey table exactly as Schema::statements() created it up to v0.1.2.
        $pdo->exec('CREATE TABLE old_passkeys (
            credential_hash CHAR(64) NOT NULL PRIMARY KEY, credential_id TEXT NOT NULL, user_id VARCHAR(191) NOT NULL,
            user_handle VARCHAR(86) NOT NULL, public_key TEXT NOT NULL, counter BIGINT NOT NULL DEFAULT 0,
            transports VARCHAR(255) NOT NULL, aaguid CHAR(36) NOT NULL, backup_eligible INTEGER NOT NULL DEFAULT 0,
            backed_up INTEGER NOT NULL DEFAULT 0, attestation_type VARCHAR(32) NOT NULL, name VARCHAR(100) NOT NULL,
            created_at DATETIME NOT NULL, last_used_at DATETIME NULL)');
        $pdo->exec("INSERT INTO old_passkeys VALUES ('".hash('sha256', 'old')."', 'b2xk', 'user-1', 'AgIC', 'pQ', 3, '[]',
            '00000000-0000-0000-0000-000000000000', 0, 0, 'none', 'Old key', '2026-11-20 10:00:00', NULL)");
        $store = new PdoCredentialStore($pdo, 'old_passkeys');

        try {
            $store->find('old');
            self::fail('The store read a table without the algorithm column.');
        } catch (\PDOException) {
            // Expected: the column does not exist yet.
        }

        self::assertSame(['ALTER TABLE old_passkeys ADD COLUMN algorithm '.($driver === 'mysql' ? 'INT' : 'INTEGER').' NULL'], Schema::upgrade($pdo, $driver, 'old_passkeys'));
        self::assertSame([], Schema::upgrade($pdo, $driver, 'old_passkeys'), 'A second run changes nothing.');

        $old = $store->find('old');
        self::assertNotNull($old);
        self::assertSame('Old key', $old->name);
        self::assertSame(3, $old->counter);
        self::assertNull($old->algorithm, 'An existing row keeps an unknown algorithm, not a guessed one.');
        self::assertSame(['unknown' => 1], $store->countByAlgorithm());

        $store->add($this->passkey('new', algorithm: -7));
        self::assertSame([-7 => 1, 'unknown' => 1], $store->countByAlgorithm());
        if ($driver === 'mysql') {
            $pdo->exec('DROP TABLE old_passkeys');
        }
    }

    public function test_a_current_table_needs_no_upgrade_and_a_missing_one_is_an_error(): void
    {
        self::assertSame([], Schema::upgrade($this->fixture->pdo, getenv('PASSKEY_TEST_DSN') ? 'mysql' : 'sqlite'));

        $this->expectException(InvalidArgumentException::class);
        Schema::upgrade(new PDO('sqlite::memory:'), 'sqlite', 'no_such_table');
    }

    /** A clean-up started by a window of a minute leaves a window of a day alone (the factor counter). */
    public function test_a_daily_rate_limit_window_survives_the_clean_up_of_short_windows(): void
    {
        foreach (PdoRateLimiter::statements('sqlite') as $statement) {
            $this->fixture->pdo->exec($statement);
        }
        $limiter = new PdoRateLimiter($this->fixture->pdo, clock: $this->fixture->clock);
        self::assertTrue($limiter->attempt('daily', 1, 86400));
        $this->fixture->clock->sleep(7200);
        // The clean-up runs on about one new window in fifty.
        for ($i = 0; $i < 1000; $i++) {
            $limiter->attempt('minute-'.$i, 1, 60);
        }

        self::assertFalse($limiter->attempt('daily', 1, 86400));
        // Short windows do not pile up for days: gone an hour after they ended.
        $count = fn (): int => (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_rate_limits')->fetchColumn();
        self::assertSame(1001, $count());
        $this->fixture->clock->sleep(3700);
        for ($i = 0; $i < 1000; $i++) {
            $limiter->attempt('later-'.$i, 1, 60);
        }
        // The daily one, the later ones, and no minute window of before.
        self::assertSame(1001, $count());
        self::assertSame(86400 - $this->fixture->clock->now()->getTimestamp() % 86400, $limiter->retryAfter('daily', 1, 86400));
        self::assertSame(0, $limiter->retryAfter('daily', 2, 86400));
    }
}
