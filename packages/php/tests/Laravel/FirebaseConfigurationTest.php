<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Firebase\AccountName;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\FirebaseException;
use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\HttpResponse;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Firebase\ResolvesAccountName;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\RelyingParty;
use Jw1980\Passkey\Tests\Support\FakeHttp;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;

/** Firebase-hub mode under the settings a deployment can get wrong or tighten. */
final class FirebaseConfigurationTest extends TestCase
{
    private string $credentials = '';

    /** Test → the method that changes the configuration for it (applied after the common part). */
    private const VARIANTS = [
        'test_an_empty_relying_party_id_is_not_replaced_by_the_host_of_the_application_url' => 'withoutRelyingPartyId',
        'test_a_blank_relying_party_id_counts_as_empty' => 'withABlankRelyingPartyId',
        'test_an_empty_origin_list_is_not_replaced_by_the_application_url' => 'withoutOrigins',
        'test_blank_origins_count_as_none' => 'withBlankOrigins',
        'test_a_hub_for_an_android_app_alone_needs_no_web_origin' => 'withOnlyAnAndroidApp',
        'test_the_rule_also_holds_when_the_application_routes_the_hub_itself' => 'withoutRoutes',
        'test_a_text_that_means_false_keeps_the_handoff_off' => 'handoffSetToText',
        'test_registration_switched_off_refuses_with_the_documented_code' => 'registrationOff',
        'test_the_account_name_settings_reach_the_hub' => 'nameFromRequestWithoutEmail',
        'test_the_email_switch_given_as_text_excludes_the_email_address' => 'emailSwitchAsText',
        'test_the_resolver_of_the_application_names_the_passkey' => 'withAResolver',
        'test_a_resolver_of_the_wrong_kind_is_a_configuration_error' => 'withAWrongResolver',
        'test_a_configuration_without_the_new_keys_behaves_as_before' => 'publishedBeforeTheseKeys',
        'test_in_production_the_handle_secret_is_required_and_app_key_is_no_fallback' => 'inProduction',
        'test_in_production_a_handle_secret_of_its_own_is_enough' => 'inProductionWithASecret',
        'test_the_handle_secret_of_a_local_environment_may_fall_back_on_the_app_key' => 'inLocal',
    ];

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $this->credentials = (string) tempnam(sys_get_temp_dir(), 'sa');
        file_put_contents($this->credentials, FirebaseKeys::serviceAccountJson());
        $app['config']->set('passkey.firebase.enabled', true);
        $app['config']->set('passkey.firebase.project_id', FirebaseKeys::PROJECT);
        $app['config']->set('passkey.firebase.credentials', $this->credentials);
        $app['config']->set('passkey.firebase.check_user_exists', false);
        // These tests look at the prompt of a first passkey after a password sign-in (PK-01 closes that by default).
        $app['config']->set('passkey.firebase.first_passkey_after_sign_in', true);
        $app['config']->set('passkey.relying_party.id', 'app.example');
        $app['config']->set('passkey.relying_party.origins', [self::ORIGIN]);
        $app->singleton(IdTokenVerifier::class, static fn () => IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys));
        // Registration needs an admin client and a notifier (SR-15): an active user without MFA.
        $app->singleton(AdminClient::class, static fn () => AdminClient::forServiceAccount(FirebaseKeys::serviceAccount(), new FakeHttp(
            static fn (string $method, string $url) => str_contains($url, 'oauth2')
                ? new HttpResponse(200, [], '{"access_token":"t","expires_in":3600}')
                : new HttpResponse(200, [], '{"users":[{"localId":"firebase-uid-1"}]}'),
        )));
        $app->singleton(PasskeyNotifier::class, static fn () => new RecordingNotifier);
        $variant = self::VARIANTS[$this->name()] ?? null;
        if ($variant !== null) {
            $this->{$variant}($app);
        }
    }

    protected function tearDown(): void
    {
        @unlink($this->credentials);
        parent::tearDown();
    }

    /** @return array<string, string> */
    private function bearer(array $overrides = []): array
    {
        return ['Authorization' => 'Bearer '.FirebaseKeys::idToken(time(), $overrides)];
    }

    private function assertHubRefusesItsConfiguration(): void
    {
        foreach ([
            $this->postJson('/passkey/login/options'),
            $this->postJson('/passkey/register/options', [], $this->bearer()),
            $this->getJson('/passkey/passkeys', $this->bearer()),
        ] as $response) {
            $response->assertStatus(500)->assertExactJson(['error' => ['code' => 'configuration', 'message' => 'The sign-in service is not available.']]);
        }
    }

    private function inProduction($app): void
    {
        $app['env'] = 'production';
        $app['config']->set('passkey.user_handle_secret', null);
    }

    private function inProductionWithASecret($app): void
    {
        $app['env'] = 'production';
        $app['config']->set('passkey.user_handle_secret', str_repeat('s', 40));
    }

    private function inLocal($app): void
    {
        $app['env'] = 'local';
        $app['config']->set('passkey.user_handle_secret', null);
    }

    private function withoutRelyingPartyId($app): void
    {
        $app['config']->set('passkey.relying_party.id', null);
    }

    private function withABlankRelyingPartyId($app): void
    {
        $app['config']->set('passkey.relying_party.id', '  ');
    }

    private function withoutOrigins($app): void
    {
        $app['config']->set('passkey.relying_party.origins', []);
    }

    private function withBlankOrigins($app): void
    {
        $app['config']->set('passkey.relying_party.origins', ['', ' ']);
    }

    private function withOnlyAnAndroidApp($app): void
    {
        $app['config']->set('passkey.relying_party.origins', []);
        $app['config']->set('passkey.android.package', 'com.example.app');
        $app['config']->set('passkey.android.fingerprints', [implode(':', str_split(str_repeat('AB', 32), 2))]);
    }

    private function withoutRoutes($app): void
    {
        $app['config']->set('passkey.routes.enabled', false);
        $app['config']->set('passkey.relying_party.id', null);
    }

    /** L25 */
    public function test_in_production_the_handle_secret_is_required_and_app_key_is_no_fallback(): void
    {
        $this->assertHubRefusesItsConfiguration();
        try {
            $this->app->make(PasskeyServer::class);
            self::fail('The handle secret fell back on APP_KEY.');
        } catch (FirebaseException $refusal) {
            self::assertSame(FirebaseException::CONFIGURATION, $refusal->errorCode);
            self::assertStringContainsString('PASSKEY_USER_HANDLE_SECRET', $refusal->getMessage());
        }
    }

    public function test_in_production_a_handle_secret_of_its_own_is_enough(): void
    {
        $server = $this->app->make(PasskeyServer::class);
        self::assertSame(hash_hmac('sha256', "passkey-user-handle\0u-1", str_repeat('s', 40)), $server->userHandle('u-1'), 'the handle comes from that secret');
    }

    public function test_the_handle_secret_of_a_local_environment_may_fall_back_on_the_app_key(): void
    {
        $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk();
    }

    public function test_an_empty_relying_party_id_is_not_replaced_by_the_host_of_the_application_url(): void
    {
        $this->assertHubRefusesItsConfiguration();
        try {
            $this->app->make(RelyingParty::class);
            self::fail('The relying party was built from APP_URL.');
        } catch (FirebaseException $refusal) {
            self::assertSame(FirebaseException::CONFIGURATION, $refusal->errorCode);
            self::assertStringContainsString('PASSKEY_RP_ID', $refusal->getMessage());
        }
    }

    public function test_a_blank_relying_party_id_counts_as_empty(): void
    {
        $this->assertHubRefusesItsConfiguration();
    }

    public function test_an_empty_origin_list_is_not_replaced_by_the_application_url(): void
    {
        $this->assertHubRefusesItsConfiguration();
        try {
            $this->app->make(RelyingParty::class);
            self::fail('The origins were taken from APP_URL.');
        } catch (FirebaseException $refusal) {
            self::assertStringContainsString('PASSKEY_ORIGINS', $refusal->getMessage());
        }
    }

    public function test_blank_origins_count_as_none(): void
    {
        $this->assertHubRefusesItsConfiguration();
    }

    public function test_a_hub_for_an_android_app_alone_needs_no_web_origin(): void
    {
        $this->postJson('/passkey/login/options')->assertOk();
        self::assertCount(1, $this->app->make(RelyingParty::class)->origins);
        self::assertStringStartsWith('android:apk-key-hash:', $this->app->make(RelyingParty::class)->origins[0]);
    }

    public function test_the_rule_also_holds_when_the_application_routes_the_hub_itself(): void
    {
        $this->expectException(FirebaseException::class);
        $this->app->make(RelyingParty::class);
    }

    public function test_the_configured_relying_party_is_used_as_given(): void
    {
        $options = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json();
        self::assertSame('app.example', $options['publicKey']['rp']['id']);
        self::assertSame([self::ORIGIN], $this->app->make(RelyingParty::class)->origins);
    }

    // --- Handoff switch -------------------------------------------------------------------------

    public function test_the_handoff_routes_do_not_exist_unless_the_handoff_is_enabled(): void
    {
        self::assertFalse(config('passkey.handoff.enabled'));
        $this->postJson('/passkey/handoff/authorize', [
            'challenge' => 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'port' => 50000, 'state' => str_repeat('s', 43),
        ], $this->bearer())->assertNotFound();
        $this->postJson('/passkey/handoff/exchange', ['code' => 'x', 'code_verifier' => 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'])->assertNotFound();
        self::assertSame(0, $this->app['db']->table('passkey_challenges')->count());
        $this->postJson('/passkey/login/options')->assertOk();
    }

    private function handoffSetToText($app): void
    {
        $app['config']->set('passkey.handoff.enabled', 'off');
    }

    public function test_a_text_that_means_false_keeps_the_handoff_off(): void
    {
        $this->postJson('/passkey/handoff/exchange', ['code' => 'x', 'code_verifier' => 'y'])->assertNotFound();
    }

    // --- Registration switch --------------------------------------------------------------------

    private function registrationOff($app): void
    {
        $app['config']->set('passkey.registration.enabled', false);
    }

    public function test_registration_switched_off_refuses_with_the_documented_code(): void
    {
        $this->postJson('/passkey/register/options', [], $this->bearer())
            ->assertForbidden()->assertExactJson(['error' => ['code' => 'registration_disabled', 'message' => 'Adding a passkey is not available.']]);
        $this->postJson('/passkey/register/verify', ['ceremony' => 'x', 'credential' => ['id' => 'x']], $this->bearer())
            ->assertForbidden()->assertJsonPath('error.code', 'registration_disabled');
        $this->postJson('/passkey/register/options')->assertUnauthorized();
        $this->postJson('/passkey/login/options')->assertOk();
        $this->getJson('/passkey/passkeys', $this->bearer())->assertOk();
        self::assertSame(0, $this->app['db']->table('passkey_challenges')->where('purpose', 'register')->count());
    }

    // --- Account name ---------------------------------------------------------------------------

    private function nameFromRequestWithoutEmail($app): void
    {
        $app['config']->set('passkey.firebase.account_name', ['email' => false, 'from_request' => true, 'default' => 'Example account']);
    }

    public function test_the_account_name_settings_reach_the_hub(): void
    {
        $device = new SoftPasskey;
        $options = $this->postJson('/passkey/register/options', ['user' => ['name' => 'Ann', 'displayName' => 'Ann de Vries']], $this->bearer())->assertOk()->json();
        self::assertSame(['Ann', 'Ann de Vries'], [$options['publicKey']['user']['name'], $options['publicKey']['user']['displayName']]);
        self::assertSame(['method' => 'reauthentication'], $options['proof']);
        $this->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'], 'credential' => $device->register($options['publicKey'], self::ORIGIN),
            'proof' => ['idToken' => FirebaseKeys::idToken(time(), ['auth_time' => time()])],
        ], $this->bearer())->assertCreated();

        // The account has a passkey now: adding another needs a multi-factor session (SR-15).
        $multiFactor = $this->bearer(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        self::assertSame('Example account', $this->postJson('/passkey/register/options', [], $multiFactor)->assertOk()->json('publicKey.user.name'));
        $this->postJson('/passkey/register/options', ['user' => ['name' => 'ann@example.com']], $multiFactor)
            ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
    }

    private function emailSwitchAsText($app): void
    {
        $app['config']->set('passkey.firebase.account_name', ['email' => 'no']);
    }

    public function test_the_email_switch_given_as_text_excludes_the_email_address(): void
    {
        $this->postJson('/passkey/register/options', [], $this->bearer())
            ->assertStatus(422)->assertExactJson(['error' => ['code' => 'account_name_required', 'message' => 'A name for the passkey is required.']]);
    }

    private function withAResolver($app): void
    {
        $app['config']->set('passkey.firebase.account_name', ['email' => false, 'resolver' => TestAccountNames::class]);
    }

    public function test_the_resolver_of_the_application_names_the_passkey(): void
    {
        $user = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json('publicKey.user');
        self::assertSame(['customer firebase-uid-1', 'Customer'], [$user['name'], $user['displayName']]);
    }

    private function withAWrongResolver($app): void
    {
        $app['config']->set('passkey.firebase.account_name', ['resolver' => \stdClass::class]);
    }

    public function test_a_resolver_of_the_wrong_kind_is_a_configuration_error(): void
    {
        $this->postJson('/passkey/register/options', [], $this->bearer())->assertStatus(500)->assertJsonPath('error.code', 'configuration');
    }

    private function publishedBeforeTheseKeys($app): void
    {
        // A configuration file published before these keys existed has none of them.
        $firebase = $app['config']->get('passkey.firebase');
        unset($firebase['account_name']);
        $app['config']->set('passkey.firebase', $firebase);
        $app['config']->set('passkey.registration', null);
    }

    public function test_a_configuration_without_the_new_keys_behaves_as_before(): void
    {
        self::assertSame('ann@example.com', $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json('publicKey.user.name'));
    }
}

final class TestAccountNames implements ResolvesAccountName
{
    public function resolve(FirebaseIdentity $identity): ?AccountName
    {
        return new AccountName('customer '.$identity->uid, 'Customer');
    }
}
