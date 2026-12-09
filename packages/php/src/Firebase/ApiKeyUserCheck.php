<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/**
 * The `active` check of an ID token without a service account (L23): the Firebase Auth REST API
 * `accounts:lookup` with the project's Web API key and the ID token itself. Firebase answers the
 * user record only for a token that is still valid for an existing user; this class refuses the
 * token when the user is disabled, when the tokens were revoked after the sign-in
 * (`validSince` later than `auth_time`), or when the answer holds no user.
 *
 * It fails closed. A refusal from Firebase for the token (400) and a user that is missing,
 * disabled or revoked give `unauthenticated`; no answer, a server error (5xx), a refusal of the
 * key itself or an answer of another shape gives `unavailable` (503): in every case the token is
 * not accepted. The Web API key is not a secret (it is in every client of the project), but it
 * is restricted in the Google Cloud console to this API.
 */
final class ApiKeyUserCheck
{
    private const ENDPOINT = 'https://identitytoolkit.googleapis.com/v1/accounts:lookup';

    public function __construct(
        private readonly string $webApiKey,
        private readonly HttpClient $http = new CurlHttpClient,
        private readonly string $endpoint = self::ENDPOINT,
    ) {
        if (preg_match('/^[A-Za-z0-9_-]{16,128}$/D', $webApiKey) !== 1) {
            throw FirebaseException::configuration('The Firebase Web API key looks wrong (16 to 128 letters, digits, - and _).');
        }
    }

    /**
     * True when the token is still accepted for the user it names.
     *
     * @throws FirebaseException `unavailable` when Firebase cannot be asked or answers unexpectedly
     */
    public function isActive(string $idToken, FirebaseIdentity $identity): bool
    {
        $response = $this->http->request(
            'POST',
            $this->endpoint.'?key='.rawurlencode($this->webApiKey),
            ['Content-Type' => 'application/json'],
            json_encode(['idToken' => $idToken], JSON_THROW_ON_ERROR),
        );
        $data = json_decode($response->body, true);

        if ($response->status === 400 && is_array($data)) {
            $message = is_array($data['error'] ?? null) && is_string($data['error']['message'] ?? null) ? $data['error']['message'] : '';
            // The token itself is what Firebase refuses: expired, revoked, malformed or of a user that is gone.
            if (preg_match('/^(INVALID_ID_TOKEN|TOKEN_EXPIRED|USER_NOT_FOUND|USER_DISABLED|CREDENTIAL_TOO_OLD_LOGIN_AGAIN)\b/', $message) === 1) {
                return false;
            }
            throw FirebaseException::unavailable('Identity Toolkit, '.($message === '' ? 'HTTP 400' : $message));
        }
        if ($response->status !== 200 || ! is_array($data)) {
            throw FirebaseException::unavailable('Identity Toolkit, HTTP '.$response->status);
        }
        $users = $data['users'] ?? null;
        if (! is_array($users) || $users === []) {
            return false;
        }
        $user = $users[0] ?? null;
        if (! is_array($user) || ($user['localId'] ?? null) !== $identity->uid) {
            // Not the user the token names: never a reason to accept.
            return false;
        }
        if (($user['disabled'] ?? false) === true) {
            return false;
        }
        $validSince = $user['validSince'] ?? null;
        if ($validSince !== null && ! (is_string($validSince) || is_int($validSince)) || (is_string($validSince) && preg_match('/^\d{1,12}$/D', $validSince) !== 1)) {
            throw FirebaseException::unavailable('Identity Toolkit, unexpected validSince');
        }

        return $validSince === null || $identity->authTime >= (int) $validSince;
    }
}
