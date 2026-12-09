<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

/** With `passkey.handoff.enabled` off (the default) the Firebase-mode handoff routes do not exist. */
final class FirebaseModeHandoffOffTest extends FirebaseModeTest
{
    protected function handoffEnabled(): bool
    {
        return false;
    }

    public function test_handoff_is_available_in_firebase_mode_when_it_is_enabled(): void
    {
        $this->postJson('/passkey/handoff/authorize', ['challenge' => 'x', 'port' => 51234, 'state' => 'y'])->assertNotFound();
        $this->postJson('/passkey/handoff/exchange', ['code' => 'x', 'code_verifier' => 'y'])->assertNotFound();
    }
}
