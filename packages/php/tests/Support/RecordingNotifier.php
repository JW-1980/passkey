<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Support;

use Closure;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\StoredPasskey;
use RuntimeException;

/** Records notifications; can be told to fail, like a mail server that is down. */
final class RecordingNotifier implements PasskeyNotifier
{
    /** @var list<string> Short form: `added:uid:name`, `removed:uid:id`, `revoked:uid:count`. */
    public array $sent = [];

    /** @var list<array{string, string, string}> [event, uid, detail]: the proof, the credential ID or the count. */
    public array $events = [];

    public bool $fail = false;

    /** Runs when told of a new passkey, before it is recorded: what another request does meanwhile. */
    public ?Closure $whileTold = null;

    public function passkeyAdded(string $userId, StoredPasskey $passkey, string $proof): void
    {
        ($this->whileTold ?? static function (): void {})($passkey);
        $this->record("added:{$userId}:{$passkey->name}", ['added', $userId, $proof]);
    }

    public function passkeyRemoved(string $userId, string $credentialId): void
    {
        $this->record("removed:{$userId}:{$credentialId}", ['removed', $userId, $credentialId]);
    }

    public function passkeysRevoked(string $userId, int $count): void
    {
        $this->record("revoked:{$userId}:{$count}", ['revoked', $userId, (string) $count]);
    }

    /** @param array{string, string, string} $event */
    private function record(string $short, array $event): void
    {
        if ($this->fail) {
            throw new RuntimeException('mail server down');
        }
        $this->sent[] = $short;
        $this->events[] = $event;
    }
}
