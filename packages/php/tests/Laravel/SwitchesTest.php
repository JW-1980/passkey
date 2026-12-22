<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Jw1980\Passkey\Laravel\PasskeyServiceProvider;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The switches of the configuration as the environment delivers them: Laravel's `env()` turns
 * only `true` and `false` into booleans, so `PASSKEY_REGISTRATION=1` arrives as the text "1".
 */
final class SwitchesTest extends TestCase
{
    private const KEYS = [
        'passkey.registration.enabled' => true,
        'passkey.registration.notifier_failure_blocks' => true,
        'passkey.registration.automatic' => false,
        'passkey.handoff.enabled' => false,
        'passkey.firebase.enabled' => false,
        'passkey.firebase.account_name.email' => true,
        'passkey.firebase.account_name.from_request' => false,
    ];

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        if ($this->name() === 'test_switches_from_the_environment_work_as_they_read') {
            // As a .env with PASSKEY_REGISTRATION=1 and PASSKEY_HANDOFF=on would give them.
            $app['config']->set('passkey.registration.enabled', '1');
            $app['config']->set('passkey.handoff.enabled', 'on');
            $app['config']->set('passkey.handoff.completer', \stdClass::class);
        }
        if ($this->name() === 'test_switches_from_the_environment_switch_off_as_they_read') {
            $app['config']->set('passkey.registration.enabled', '0');
            $app['config']->set('passkey.handoff.enabled', 'no');
        }
    }

    /** @return iterable<string, array{mixed, bool}> */
    public static function readable(): iterable
    {
        foreach ([true, 1, '1', 'true', 'TRUE', 'True', 'on', 'On', 'yes', 'YES', ' true '] as $index => $value) {
            yield "on #{$index}" => [$value, true];
        }
        foreach ([false, 0, '0', 'false', 'FALSE', 'off', 'OFF', 'no', 'No', ''] as $index => $value) {
            yield "off #{$index}" => [$value, false];
        }
    }

    #[DataProvider('readable')]
    public function test_a_switch_reads_the_usual_spellings_the_same_for_every_key(mixed $value, bool $expected): void
    {
        foreach (self::KEYS as $key => $default) {
            self::assertSame($expected, PasskeyServiceProvider::switchValue($value, $default, $key), $key);
        }
    }

    public function test_a_missing_key_keeps_its_default(): void
    {
        foreach (self::KEYS as $key => $default) {
            self::assertSame($default, PasskeyServiceProvider::switchValue(null, $default, $key));
        }
    }

    /** @return iterable<string, array{mixed}> */
    public static function unreadable(): iterable
    {
        foreach (['maybe', 'enabled', 'disabled', '2', 'ja', 'true;', 'y', 'n', 2, -1, 1.0, [], ['true']] as $index => $value) {
            yield "#{$index}" => [$value];
        }
    }

    #[DataProvider('unreadable')]
    public function test_an_unreadable_value_is_a_configuration_error_for_every_key(mixed $value): void
    {
        foreach (self::KEYS as $key => $default) {
            try {
                PasskeyServiceProvider::switchValue($value, $default, $key);
                self::fail("{$key} accepted an unreadable value");
            } catch (LogicException $error) {
                self::assertStringContainsString($key, $error->getMessage());
                self::assertStringContainsString('true or false', $error->getMessage());
            }
        }
    }

    public function test_the_application_does_not_start_with_an_unreadable_switch(): void
    {
        foreach (array_keys(self::KEYS) as $key) {
            $before = config($key);
            config()->set($key, 'maybe');
            try {
                (new PasskeyServiceProvider($this->app))->boot();
                self::fail("the provider booted with {$key} = maybe");
            } catch (LogicException $error) {
                self::assertStringContainsString($key, $error->getMessage());
            }
            config()->set($key, $before);
        }
    }

    public function test_after_start_up_every_switch_is_a_boolean(): void
    {
        foreach (self::KEYS as $key => $default) {
            self::assertSame($default, config($key), $key);
        }
    }

    public function test_switches_from_the_environment_work_as_they_read(): void
    {
        self::assertTrue(config('passkey.registration.enabled'));
        self::assertTrue(config('passkey.handoff.enabled'));
        // Registration is on …
        $this->actingAs($this->user())->postJson('/passkey/register/options')->assertOk();
        // … and the handoff routes exist (a bad request, not a missing page).
        self::assertNotSame(404, $this->postJson('/passkey/handoff/exchange', [])->getStatusCode());
        self::assertNotSame(404, $this->postJson('/passkey/handoff/deny', [])->getStatusCode());
    }

    public function test_switches_from_the_environment_switch_off_as_they_read(): void
    {
        self::assertFalse(config('passkey.registration.enabled'));
        self::assertFalse(config('passkey.handoff.enabled'));
        $this->actingAs($this->user())->postJson('/passkey/register/options')
            ->assertForbidden()->assertJsonPath('error.code', 'registration_disabled');
        $this->postJson('/passkey/handoff/exchange', [])->assertNotFound();
        $this->postJson('/passkey/handoff/deny', [])->assertNotFound();
    }
}
