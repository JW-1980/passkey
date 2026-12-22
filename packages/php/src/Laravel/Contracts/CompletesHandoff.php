<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Jw1980\Passkey\Handoff\HandoffGrant;
use Jw1980\Passkey\PasskeyException;

/** The application's part of the sign-in handoff to the desktop app or a configured web or native client. */
interface CompletesHandoff
{
    /**
     * Called when the browser page asks for a code, after the request itself was checked. Refuse
     * here when the browser session is not strong enough to hand over (for example: no second
     * factor yet), or when this account may not sign in to the client.
     *
     * @param  string|null  $client  The configured web or native client the code is for; null for the desktop
     *                               app (loopback).
     * @return array<string, mixed> Context stored with the code and returned at the exchange.
     *
     * @throws PasskeyException to refuse
     */
    public function approve(Request $request, Authenticatable $user, ?string $client = null): array;

    /**
     * Called when the desktop app or a web or native client redeemed its code: issue its session. Choose what
     * the session is good for (the audience of a token, its abilities) from `$grant->client`.
     *
     * @return array<string, mixed> The answer to the app or client, for example a token and its expiry.
     */
    public function complete(Request $request, HandoffGrant $grant): array;
}
