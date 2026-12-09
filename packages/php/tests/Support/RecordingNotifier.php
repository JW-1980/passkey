<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Support;

use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\PasskeyNotifier;
use Jw1980\Passkey\StoredPasskey;
use RuntimeException;

/** Records notifications; can be told to fail, like a mail server that is down. */
final class RecordingNotifier implements PasskeyNotifier
{
    /** @var list<string> */
    public array $sent = [];

    public bool $fail = false;

    public function passkeyAdded(FirebaseIdentity $identity, StoredPasskey $passkey): void
    {
        if ($this->fail) {
            throw new RuntimeException('mail server down');
        }
        $this->sent[] = "added:{$identity->uid}:{$passkey->name}";
    }

    public function passkeysRevoked(string $uid, int $count): void
    {
        $this->sent[] = "revoked:{$uid}:{$count}";
    }
}
