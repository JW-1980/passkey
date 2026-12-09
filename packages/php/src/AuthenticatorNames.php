<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

/**
 * Names the provider of an authenticator, for a passkey that was registered without a name (L20).
 * The application supplies the data (for example from the community list of AAGUIDs); the library
 * bundles none, because the list changes and its accuracy is not the library's to vouch for.
 */
interface AuthenticatorNames
{
    /**
     * @param  string  $aaguid  The authenticator's AAGUID in lower-case RFC 4122 form (all zeros when
     *                          it does not say).
     * @return string|null The provider's name, or null when it is not known.
     */
    public function nameFor(string $aaguid): ?string;
}
