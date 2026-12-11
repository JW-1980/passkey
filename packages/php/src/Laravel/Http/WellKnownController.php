<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Http;

use Illuminate\Http\JsonResponse;
use Jw1980\Passkey\RelyingParty;
use Jw1980\Passkey\WellKnown;

final class WellKnownController
{
    public function assetLinks(): JsonResponse
    {
        return new JsonResponse(WellKnown::assetLinks(
            (string) config('passkey.android.package'),
            array_values((array) config('passkey.android.fingerprints')),
            // A published config from before L26 has no `relations`: the default then.
            array_values(array_map('strval', (array) config('passkey.android.relations', []))) ?: ['delegate_permission/common.get_login_creds'],
        ));
    }

    public function appleAppSiteAssociation(): JsonResponse
    {
        return new JsonResponse(WellKnown::appleAppSiteAssociation(array_values((array) config('passkey.apple.app_ids'))));
    }

    public function relatedOrigins(RelyingParty $relyingParty): JsonResponse
    {
        return new JsonResponse(WellKnown::relatedOrigins($relyingParty));
    }

    public function passkeyEndpoints(): JsonResponse
    {
        $string = static fn (mixed $v): ?string => is_string($v) && $v !== '' ? $v : null;

        return new JsonResponse(WellKnown::passkeyEndpoints(
            $string(config('passkey.endpoints.enroll')),
            $string(config('passkey.endpoints.manage')),
            array_values(array_map('intval', (array) config('passkey.algorithms', []))),
        ));
    }
}
