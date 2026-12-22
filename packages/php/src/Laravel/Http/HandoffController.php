<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Http;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\Laravel\Contracts\CompletesHandoff;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\PasskeyException;

final class HandoffController
{
    public function __construct(
        private readonly HandoffServer $handoff,
        private readonly CompletesHandoff $completer,
        private readonly ResolvesPasskeyUser $users,
        private readonly AuthFactory $auth,
    ) {}

    /**
     * Browser page, signed in: issue a code for the desktop app (`port`, loopback) or for a
     * configured web client (`client`). Exactly one of the two. A configured native client
     * (`handoff.native_clients`) takes no `port` and no `state` and gets the code itself: `{code}`.
     */
    public function authorize(Request $request): JsonResponse
    {
        $account = $this->auth->guard(config('passkey.guard'))->user();
        if ($account === null) {
            abort(401);
        }
        $challenge = $request->input('challenge');
        $port = $request->input('port');
        $client = $request->input('client');
        $state = $request->input('state');
        if (is_string($client) && $this->handoff->isNativeClient($client)) {
            return $this->authorizeNative($request, $account, $client);
        }
        if (! is_string($challenge) || ! is_string($state) || ($port === null) === ($client === null)
            || ($port !== null && ! is_int($port)) || ($client !== null && ! is_string($client))) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }
        // Nothing of the application runs for a request that would get no code anyway.
        $this->handoff->checkRequest($challenge, $state, $port, $client);
        $context = $this->completer->approve($request, $account, $client);
        $userId = $this->users->resolve($account)->id;

        return new JsonResponse([
            'redirect' => match (true) {
                $port !== null => $this->handoff->authorize($userId, $challenge, $port, $state, $context),
                $client !== null => $this->handoff->authorizeClient($userId, $challenge, $client, $state, $context),
                // Excluded above; not reachable.
                default => throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.'),
            },
        ]);
    }

    private function authorizeNative(Request $request, Authenticatable $account, string $client): JsonResponse
    {
        $challenge = $request->input('challenge');
        if (! is_string($challenge) || $request->input('port') !== null || $request->input('state') !== null) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }
        $this->handoff->checkNativeRequest($challenge, $client);
        $context = $this->completer->approve($request, $account, $client);
        $response = new JsonResponse([
            'code' => $this->handoff->authorizeNative($this->users->resolve($account)->id, $challenge, $client, $context),
        ]);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }

    /**
     * Browser page, signed in: the person declined the sign-in of a web client. Answers with the
     * client's configured address that says so; no code is issued.
     */
    public function deny(Request $request): JsonResponse
    {
        if ($this->auth->guard(config('passkey.guard'))->user() === null) {
            abort(401);
        }
        $client = $request->input('client');
        $state = $request->input('state');
        if (! is_string($client) || ! is_string($state)) {
            throw PasskeyException::invalidRequest('The sign-in handoff request is not valid.');
        }

        return new JsonResponse(['redirect' => $this->handoff->denyClient($client, $state)]);
    }

    /** Desktop app, or web or native client (with its `client` name): redeem the code. */
    public function exchange(Request $request): JsonResponse
    {
        $code = $request->input('code');
        $verifier = $request->input('code_verifier');
        $client = $request->input('client');
        if (! is_string($code) || ! is_string($verifier) || ($client !== null && ! is_string($client))) {
            throw PasskeyException::invalidHandoff();
        }

        $grant = $client !== null && $this->handoff->isNativeClient($client)
            ? $this->handoff->exchangeNative($code, $verifier, $client)
            : $this->handoff->exchange($code, $verifier, $client);
        $response = new JsonResponse($this->completer->complete($request, $grant));
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
