<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/**
 * Lets the application name a Firebase user in the passkey prompt from its own data (a username,
 * a customer number) instead of what the ID token holds.
 */
interface ResolvesAccountName
{
    /** Null: the application has no name for this user; the next source of {@see AccountNames} is used. */
    public function resolve(FirebaseIdentity $identity): ?AccountName;
}
