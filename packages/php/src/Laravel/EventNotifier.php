<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel;

use Illuminate\Contracts\Events\Dispatcher;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Laravel\Events\PasskeyDeleted;
use Jw1980\Passkey\Laravel\Events\PasskeyRegistered;
use Jw1980\Passkey\StoredPasskey;

/**
 * The Firebase hub's default notifier in Laravel: dispatches {@see PasskeyRegistered} and
 * {@see PasskeyDeleted}, the same events as the session routes. Listen to them to send the
 * security e-mail and write the audit entry. A listener that throws on {@see PasskeyRegistered}
 * makes the registration fail and removes the new passkey again; queue the mail itself.
 */
final class EventNotifier implements PasskeyNotifier
{
    public function __construct(private readonly Dispatcher $events) {}

    public function passkeyAdded(string $userId, StoredPasskey $passkey, string $proof): void
    {
        $this->events->dispatch(new PasskeyRegistered($passkey, $proof));
    }

    public function passkeyRemoved(string $userId, string $credentialId): void
    {
        $this->events->dispatch(new PasskeyDeleted($userId, $credentialId));
    }
}
