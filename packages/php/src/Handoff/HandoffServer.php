<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Handoff;

use InvalidArgumentException;
use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\Contracts\ChallengeStore;
use Jw1980\Passkey\PasskeyException;

/**
 * Server side of the sign-in handoff (RFC 8252 with PKCE, RFC 7636).
 *
 * A desktop app cannot use a passkey in its own webview: the passkey belongs to the web domain.
 * So the app opens the system browser on a page of that domain. There the person signs in with the
 * passkey and approves; the page calls {@see authorize()} and sends the browser to the loopback
 * address of the app with a single-use code. The app redeems the code with {@see exchange()}.
 * A web client on another origin does the same with {@see authorizeClient()}: the code goes to the
 * fixed `https` address that the server's configuration holds for that client's name.
 *
 * - The code goes only to `http://127.0.0.1:<port><callbackPath>` or to a configured client's
 *   address. The server builds or looks up that address itself; a caller cannot supply a redirect
 *   address.
 * - The code is bound to where it was issued for: a code of a client redeems only with that
 *   client's name, a loopback code only without one.
 * - The code is bound to the app's PKCE challenge: without the verifier, which never leaves the
 *   app, an intercepted code is worthless.
 * - The code is single-use (also after a failed exchange) and short-lived.
 *
 * A native app named in the configuration (no return address at all) asks for its code itself with
 * {@see authorizeNative()} and hands it on; it redeems only with {@see exchangeNative()} and that
 * name, never as a web or a loopback code, and the other way round.
 */
final class HandoffServer
{
    private const TOKEN = '/^[A-Za-z0-9_-]{43}$/D';

    private const CLIENT_NAME = '/^[A-Za-z0-9._-]{1,64}$/D';

    /** @var array<string, string> Client name to the exact `https` address its codes go to. */
    private readonly array $clients;

    /** @var list<string> */
    private readonly array $nativeClients;

    /**
     * @param  array<array-key, mixed>  $clients  Client name to exact `https` address (see {@see validateClients()}).
     * @param  array<array-key, mixed>  $nativeClients  Names of native apps (see {@see validateNativeClients()}).
     */
    public function __construct(
        private readonly ChallengeStore $codes,
        private readonly string $callbackPath = '/callback',
        private readonly int $codeTtlSeconds = 60,
        array $clients = [],
        array $nativeClients = [],
    ) {
        $this->clients = self::validateClients($clients);
        $this->nativeClients = self::validateNativeClients($nativeClients, $this->clients);
        if (preg_match('#^/[A-Za-z0-9/_-]*$#D', $callbackPath) !== 1) {
            throw new InvalidArgumentException('The callback path must start with "/" and hold only letters, digits, "/", "_" and "-".');
        }
        if ($codeTtlSeconds < 10 || $codeTtlSeconds > 600) {
            throw new InvalidArgumentException('The code lifetime must be 10 to 600 seconds.');
        }
    }

    /**
     * Checks a map of client name to return address and gives it back. A name is 1 to 64 letters,
     * digits, `.`, `_` or `-`. An address is an exact `https` URI of printable ASCII, with a host
     * and without user info, query (`?`) or fragment (`#`): the server appends `?code=…&state=…`
     * to it as it stands. Anything else is a configuration error.
     *
     * @param  array<array-key, mixed>  $clients
     * @return array<string, string>
     *
     * @throws InvalidArgumentException
     */
    public static function validateClients(array $clients): array
    {
        $valid = [];
        foreach ($clients as $name => $address) {
            // PHP turns a key of digits only ("123") into a number, as it does the keys of a list.
            if (is_int($name)) {
                throw new InvalidArgumentException('passkey.handoff.clients must be keyed by client name; a name of digits only (or a list without names) is not supported. Put at least one letter in the name.');
            }
            if (preg_match(self::CLIENT_NAME, $name) !== 1) {
                throw new InvalidArgumentException('passkey.handoff.clients must map a client name (letters, digits, ".", "_" and "-") to an https address.');
            }
            if (! is_string($address) || preg_match('/^[\x21-\x7E]+$/D', $address) !== 1
                || ! str_starts_with($address, 'https://') || strpbrk($address, '?#\\') !== false) {
                throw new InvalidArgumentException("The handoff client '{$name}' needs an https address without query or fragment.");
            }
            $parts = parse_url($address);
            if (! is_array($parts) || ($parts['host'] ?? '') === '' || isset($parts['user']) || isset($parts['pass'])) {
                throw new InvalidArgumentException("The handoff client '{$name}' needs an https address with a host and without user info.");
            }
            $valid[$name] = $address;
        }

        return $valid;
    }

    /**
     * Checks the list of native client names and gives it back. A name has the form of a web client
     * name, appears once and is not also a web client. Anything else is a configuration error.
     *
     * @param  array<array-key, mixed>  $names
     * @param  array<string, string>  $webClients  The checked web clients.
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    public static function validateNativeClients(array $names, array $webClients = []): array
    {
        if (! array_is_list($names)) {
            throw new InvalidArgumentException('passkey.handoff.native_clients must be a list of client names.');
        }
        $valid = [];
        foreach ($names as $name) {
            if (! is_string($name) || preg_match(self::CLIENT_NAME, $name) !== 1) {
                throw new InvalidArgumentException('passkey.handoff.native_clients must list client names (letters, digits, ".", "_" and "-").');
            }
            if (in_array($name, $valid, true) || isset($webClients[$name])) {
                throw new InvalidArgumentException("The handoff client '{$name}' is configured twice.");
            }
            $valid[] = $name;
        }

        return $valid;
    }

    public function isNativeClient(string $client): bool
    {
        return in_array($client, $this->nativeClients, true);
    }

    /**
     * Issues a code for the signed-in account to a configured native app, which has no return
     * address: the code itself is the answer, bound to the app's name and PKCE challenge.
     *
     * @param  array<string, mixed>  $context  Handed back by {@see exchangeNative()}.
     */
    public function authorizeNative(string $userId, string $challenge, string $client, array $context = []): string
    {
        self::requireUser($userId);
        $this->checkNativeRequest($challenge, $client);

        return $this->issue('handoff-native', $userId, $challenge, $client, $context);
    }

    /**
     * Refuses a native request no code would be issued for: a malformed challenge or a name that
     * is not configured. Call it before anything that acts on the request.
     *
     * @throws PasskeyException
     */
    public function checkNativeRequest(string $challenge, string $client): void
    {
        if (preg_match(self::TOKEN, $challenge) !== 1 || ! $this->isNativeClient($client)) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }
    }

    /**
     * Redeems the code of a native app, with the app's name. Same refusal for every failure; the
     * code is spent either way. A web or loopback code is refused here.
     */
    public function exchangeNative(string $code, string $codeVerifier, string $client): HandoffGrant
    {
        // Redeemed first: the code is spent also when the name is not (or no longer) configured.
        $grant = $this->redeem('handoff-native', $code, $codeVerifier, $client);
        if (! $this->isNativeClient($client)) {
            throw PasskeyException::invalidHandoff();
        }

        return $grant;
    }

    /**
     * Issues a code for the signed-in account and returns the loopback address to send the browser
     * to. Call this only after the person approved on a page that showed what they approve.
     *
     * @param  string  $challenge  The app's PKCE S256 challenge (43 base64url characters).
     * @param  array<string, mixed>  $context  Handed back by {@see exchange()}, for example the
     *                                         assurance level of the browser session.
     */
    public function authorize(string $userId, string $challenge, int $port, string $state, array $context = []): string
    {
        self::requireUser($userId);
        $this->checkRequest($challenge, $state, $port, null);
        $code = $this->issue('handoff', $userId, $challenge, null, $context);

        return "http://127.0.0.1:{$port}{$this->callbackPath}?code={$code}&state={$state}";
    }

    /**
     * Like {@see authorize()}, for a web client on another origin: returns the configured `https`
     * address of `$client` with the code. An unknown client gets no code.
     *
     * @param  array<string, mixed>  $context  Handed back by {@see exchange()}.
     */
    public function authorizeClient(string $userId, string $challenge, string $client, string $state, array $context = []): string
    {
        self::requireUser($userId);
        $this->checkRequest($challenge, $state, null, $client);
        $code = $this->issue('handoff', $userId, $challenge, $client, $context);

        return "{$this->clients[$client]}?code={$code}&state={$state}";
    }

    /**
     * Refuses a request no code would be issued for: a malformed challenge or state, not exactly
     * one of `$port` (desktop app) and `$client` (web client), a port outside 1024 to 65535 or an
     * unknown client. Call it before anything that acts on the request.
     *
     * @throws PasskeyException
     */
    public function checkRequest(string $challenge, string $state, ?int $port, ?string $client): void
    {
        if (preg_match(self::TOKEN, $challenge) !== 1 || preg_match(self::TOKEN, $state) !== 1
            || ($port === null) === ($client === null)
            || ($port !== null && ($port < 1024 || $port > 65535))
            || ($client !== null && ! isset($this->clients[$client]))) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }
    }

    /**
     * The address that tells a web client the person declined: its configured address with
     * `error=denied` and the request's `state`. No code is issued. For the desktop app the page
     * builds the loopback address itself.
     *
     * @throws PasskeyException for an unknown client or a malformed state
     */
    public function denyClient(string $client, string $state): string
    {
        $address = $this->clients[$client] ?? null;
        if ($address === null || preg_match(self::TOKEN, $state) !== 1) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }

        return "{$address}?error=denied&state={$state}";
    }

    /**
     * Redeems a code. Every failure gives the same refusal, and the code is spent either way.
     *
     * @param  string|null  $client  The name of the web client that redeems; null for the desktop
     *                               app (loopback). It must be exactly what the code was issued for.
     */
    public function exchange(string $code, string $codeVerifier, ?string $client = null): HandoffGrant
    {
        return $this->redeem('handoff', $code, $codeVerifier, $client);
    }

    /** @param 'handoff'|'handoff-native' $purpose */
    private function redeem(string $purpose, string $code, string $codeVerifier, ?string $client): HandoffGrant
    {
        // RFC 7636 §4.1: 43 to 128 unreserved characters.
        if (preg_match(self::TOKEN, $code) !== 1 || preg_match('/^[A-Za-z0-9._~-]{43,128}$/D', $codeVerifier) !== 1) {
            throw PasskeyException::invalidHandoff();
        }
        $payload = $this->codes->pull(self::key($code));
        $state = $payload === null ? null : json_decode($payload, true);
        if (! is_array($state) || ($state['purpose'] ?? null) !== $purpose
            || ! is_string($state['userId'] ?? null) || ! is_string($state['challenge'] ?? null)) {
            throw PasskeyException::invalidHandoff();
        }
        $expected = Base64Url::encode(hash('sha256', $codeVerifier, true));
        if (! hash_equals($state['challenge'], $expected) || ($state['client'] ?? null) !== $client) {
            throw PasskeyException::invalidHandoff();
        }
        /** @var array<string, mixed> $context */
        $context = is_array($state['context'] ?? null) ? $state['context'] : [];

        return new HandoffGrant($state['userId'], $context, is_string($state['client'] ?? null) ? $state['client'] : null);
    }

    private static function requireUser(string $userId): void
    {
        if ($userId === '') {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }
    }

    /** @param array<string, mixed> $context */
    private function issue(string $purpose, string $userId, string $challenge, ?string $client, array $context): string
    {
        $payload = ['purpose' => $purpose, 'userId' => $userId, 'challenge' => $challenge, 'context' => $context];
        if ($client !== null) {
            $payload['client'] = $client;
        }
        $code = Base64Url::encode(random_bytes(32));
        $this->codes->put(self::key($code), json_encode($payload, JSON_THROW_ON_ERROR), $this->codeTtlSeconds);

        return $code;
    }

    private static function key(string $code): string
    {
        return 'handoff:'.hash('sha256', $code);
    }
}
