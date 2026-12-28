<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Events;

use Jw1980\Passkey\Firebase\Http\HubRejection;

/** The auth hub refused a request. For the security log: never holds a token or an e-mail address. */
final class PasskeyHubRejected
{
    public function __construct(public readonly HubRejection $rejection) {}
}
