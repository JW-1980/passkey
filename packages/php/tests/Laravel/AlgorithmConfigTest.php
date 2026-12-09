<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Jw1980\Passkey\AlgorithmPolicy;
use Jw1980\Passkey\Contracts\CredentialStore;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use PHPUnit\Framework\Attributes\DataProvider;

/** `passkey.algorithms` and the migration that records the algorithm per passkey. */
final class AlgorithmConfigTest extends TestCase
{
    public function test_the_default_config_advertises_es256_then_rs256_and_records_the_algorithm(): void
    {
        $user = $this->user();
        $options = $this->actingAs($user)->postJson('/passkey/register/options')->assertOk()->json();
        self::assertSame([['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]], $options['publicKey']['pubKeyCredParams']);

        $this->enroll($user);
        self::assertSame(-7, (int) DB::table('passkeys')->value('algorithm'));
        self::assertSame([-7 => 1], $this->app->make(CredentialStore::class)->countByAlgorithm());
    }

    public function test_a_configured_list_comes_from_numeric_strings_as_in_the_environment(): void
    {
        $this->app['config']->set('passkey.algorithms', ['-257', ' -7 ']);

        $options = $this->actingAs($this->user())->postJson('/passkey/register/options')->assertOk()->json();
        self::assertSame([['type' => 'public-key', 'alg' => -257], ['type' => 'public-key', 'alg' => -7]], $options['publicKey']['pubKeyCredParams']);
    }

    public function test_a_list_without_es256_refuses_an_es256_passkey(): void
    {
        $this->app['config']->set('passkey.algorithms', [-257]);
        $user = $this->user();
        $options = $this->actingAs($user)->postJson('/passkey/register/options')->assertOk()->json();

        $this->actingAs($user)->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], self::ORIGIN),
        ])->assertStatus(400)->assertJsonPath('error.code', 'invalid_registration');
        self::assertSame(0, DB::table('passkeys')->count());
    }

    /** @return iterable<string, array{mixed}> */
    public static function badConfig(): iterable
    {
        yield 'EdDSA' => [[-8]];
        yield 'ML-DSA-65 on a runtime without it, or a word' => [[AlgorithmPolicy::isSupported(-49) ? 'ml-dsa' : -49]];
        yield 'not a list' => ['-7,-257'];
        yield 'empty' => [[]];
    }

    #[DataProvider('badConfig')]
    public function test_an_unusable_algorithm_list_stops_the_server_from_being_built(mixed $algorithms): void
    {
        $this->app['config']->set('passkey.algorithms', $algorithms);

        $this->expectException(InvalidArgumentException::class);
        $this->app->make(PasskeyServer::class);
    }

    public function test_the_algorithm_migration_applies_to_a_table_of_an_earlier_version(): void
    {
        // Back to the schema of v0.1.2: only the newest package migration is rolled back.
        $this->artisan('migrate:rollback', ['--step' => 1])->run();
        self::assertTrue(Schema::hasTable('passkeys'));
        self::assertFalse(Schema::hasColumn('passkeys', 'algorithm'));
        DB::table('passkeys')->insert([
            'credential_hash' => hash('sha256', 'old'), 'credential_id' => 'b2xk', 'user_id' => '1', 'user_handle' => 'AgIC',
            'public_key' => 'pQ', 'counter' => 2, 'transports' => '[]', 'aaguid' => '00000000-0000-0000-0000-000000000000',
            'backup_eligible' => false, 'backed_up' => false, 'attestation_type' => 'none', 'name' => 'Old key',
            'created_at' => '2026-11-20 10:00:00', 'last_used_at' => null,
        ]);

        $this->artisan('migrate')->run();

        self::assertTrue(Schema::hasColumn('passkeys', 'algorithm'));
        self::assertNull(DB::table('passkeys')->value('algorithm'), 'An existing row keeps an unknown algorithm.');
        $store = $this->app->make(CredentialStore::class);
        self::assertSame('Old key', $store->find('old')?->name);
        self::assertSame(['unknown' => 1], $store->countByAlgorithm());

        $this->enroll($this->user());
        self::assertSame([-7 => 1, 'unknown' => 1], $store->countByAlgorithm());
    }
}
