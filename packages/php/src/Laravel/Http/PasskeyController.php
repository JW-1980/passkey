<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Http;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HttpResponse;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Laravel\Contracts\AllowsAutomaticPasskey;
use Jw1980\Passkey\Laravel\Contracts\CompletesLogin;
use Jw1980\Passkey\Laravel\Contracts\ConfirmsStepUp;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\Laravel\EventNotifier;
use Jw1980\Passkey\Laravel\Events\PasskeyAuthenticated;
use Jw1980\Passkey\Laravel\Events\PasskeyDeleted;
use Jw1980\Passkey\Laravel\Events\PasskeyRegistered;
use Jw1980\Passkey\Laravel\Events\PasskeyRejected;
use Jw1980\Passkey\Laravel\SessionStepUp;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\PasskeyUser;
use Jw1980\Passkey\StoredPasskey;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class PasskeyController
{
    public function __construct(
        private readonly PasskeyServer $server,
        private readonly ResolvesPasskeyUser $users,
        private readonly CompletesLogin $login,
        private readonly AuthFactory $auth,
        private readonly Dispatcher $events,
        private readonly Container $container,
    ) {}

    public function registerOptions(Request $request): JsonResponse
    {
        return $this->guarded($request, function () use ($request): JsonResponse {
            // Both name something only the Firebase hub has; refused rather than silently ignored.
            if ($request->has('user') || $request->has('purpose')) {
                throw PasskeyException::invalidRequest('A user name or a purpose is not supported here.');
            }
            $automatic = $request->input('automatic');
            if ($automatic !== null && ! is_bool($automatic)) {
                throw PasskeyException::invalidRequest('The automatic field must be true or false.');
            }
            $user = $this->passkeyUser($request);
            if ($automatic !== true) {
                if (! $this->server->registrationEnabled()) {
                    throw PasskeyException::registrationDisabled();
                }
                $this->requireStepUp($request, ConfirmsStepUp::REGISTER);

                return new JsonResponse($this->server->beginRegistration($user)->toArray());
            }
            if (! $this->server->registrationEnabled()) {
                throw PasskeyException::registrationDisabled();
            }
            $proof = $this->automaticProof($request, $user);

            return new JsonResponse($this->server->beginRegistration($user, ['automaticProof' => $proof], automatic: true)->toArray());
        });
    }

    public function registerVerify(Request $request): JsonResponse
    {
        return $this->guarded($request, function () use ($request): JsonResponse {
            $name = $request->input('name');
            if ($name !== null && ! is_string($name)) {
                throw PasskeyException::invalidRequest('The passkey name must be text.');
            }
            $ceremony = self::ceremony($request);
            $credential = self::credential($request);
            $user = $this->passkeyUser($request);
            $notifier = $this->boundNotifier();
            $proof = 'session';
            // Whether the ceremony is automatic comes from the server's own state, not from this request.
            $authorize = function (array $context, int $startedAt, bool $automatic) use ($request, $user, &$proof): void {
                if (! $automatic) {
                    $this->requireStepUp($request, ConfirmsStepUp::REGISTER);

                    return;
                }
                // Checked again: the switch, the application's proof and the passkeys may have changed.
                $demanded = $context['automaticProof'] ?? null;
                if (! is_string($demanded) || ! hash_equals($demanded, $this->automaticProof($request, $user))) {
                    throw PasskeyException::automaticRegistrationRefused();
                }
                $proof = 'password-automatic';
            };
            $passkey = $this->server->finishRegistration(
                $ceremony,
                $credential,
                $user,
                $name,
                $authorize,
                $notifier === null ? null : function (StoredPasskey $new) use ($notifier, $user, &$proof): void {
                    $this->announce($notifier, $user->id, $new, $proof);
                },
            );
            // Another registration may have stored a passkey after the last check. An automatic one
            // then removes its own, whichever was first: the creation times are set before the holder
            // is told, so their order says nothing about which was stored first.
            if ($proof === 'password-automatic' && count($this->server->passkeys($user->id)) > 1) {
                $this->server->delete($user->id, $passkey->id());
                throw self::accountHasPasskey();
            }
            // The event notifier has dispatched PasskeyRegistered already, before the passkey was stored.
            if (! $notifier instanceof EventNotifier) {
                $this->events->dispatch(new PasskeyRegistered($passkey, $proof === 'session' ? null : $proof));
            }

            return new JsonResponse(['passkey' => $passkey->toSummary()], 201);
        });
    }

    public function loginOptions(Request $request): JsonResponse
    {
        // Someone who is already signed in can only confirm with a passkey of that account.
        return $this->guarded($request, fn (): JsonResponse => new JsonResponse(
            $this->server->beginAuthentication($this->userId($request))->toArray(),
        ));
    }

    public function loginVerify(Request $request): Response
    {
        return $this->guarded($request, function () use ($request): Response {
            $result = $this->server->finishAuthentication(self::ceremony($request), self::credential($request));
            $this->events->dispatch(new PasskeyAuthenticated($result));
            $answer = $this->login->complete($request, $result);
            if (! is_array($answer)) {
                return $answer;
            }
            // Additive: lets the browser tell its passkey provider which passkeys still exist.
            $answer['signal'] ??= $this->server->signals($result->userId);

            return new JsonResponse($answer);
        });
    }

    public function index(Request $request): JsonResponse
    {
        $user = $this->passkeyUser($request);

        return new JsonResponse([
            'passkeys' => array_map(
                static fn (StoredPasskey $passkey): array => $passkey->toSummary(),
                $this->server->passkeys($user->id),
            ),
            // Additive: input for signalAllAcceptedCredentials and signalCurrentUserDetails.
            'signal' => $this->server->signals($user->id) + ['name' => $user->name, 'displayName' => $user->displayName],
        ]);
    }

    public function update(Request $request, string $passkey): JsonResponse
    {
        return $this->guarded($request, function () use ($request, $passkey): JsonResponse {
            $name = $request->input('name');
            if (! is_string($name)) {
                throw PasskeyException::invalidRequest('The passkey name must be text.');
            }

            return new JsonResponse(['passkey' => $this->server->rename($this->passkeyUser($request)->id, $passkey, $name)->toSummary()]);
        });
    }

    public function destroy(Request $request, string $passkey): Response
    {
        return $this->guarded($request, function () use ($request, $passkey): Response {
            $userId = $this->passkeyUser($request)->id;
            $this->requireStepUp($request, ConfirmsStepUp::DELETE);
            $this->server->delete($userId, $passkey);
            $this->notifyRemoved($userId, $passkey);

            return new HttpResponse(status: 204);
        });
    }

    /**
     * PK-04: adding and removing need a fresh confirmation unless `passkey.step_up.enabled` is false.
     *
     * @param  ConfirmsStepUp::REGISTER|ConfirmsStepUp::DELETE  $action
     */
    private function requireStepUp(Request $request, string $action): void
    {
        if (config('passkey.step_up.enabled') === false) {
            return;
        }
        $stepUp = $this->container->make($this->container->bound(ConfirmsStepUp::class) ? ConfirmsStepUp::class : SessionStepUp::class);
        if (! $stepUp instanceof ConfirmsStepUp) {
            error_log('passkey: configuration error: the container binding of '.ConfirmsStepUp::class.' must implement it.');
            throw PasskeyException::configuration();
        }
        $account = $this->account($request);
        if ($account === null || ! $stepUp->confirmed($request, $account, $action)) {
            throw PasskeyException::reauthenticationRequired();
        }
    }

    /**
     * Tells the holder that a passkey is gone and dispatches {@see PasskeyDeleted} once. The removal
     * has happened: a failure is only logged.
     */
    private function notifyRemoved(string $userId, string $credentialId): void
    {
        $notifier = $this->boundNotifier();
        try {
            $notifier?->passkeyRemoved($userId, $credentialId);
        } catch (Throwable $failure) {
            error_log('passkey: the notice of a removed passkey could not be delivered ('.$failure::class.')');
        }
        // The event notifier has dispatched it already.
        if (! $notifier instanceof EventNotifier) {
            $this->events->dispatch(new PasskeyDeleted($userId, $credentialId));
        }
    }

    /**
     * @template T of Response
     *
     * @param  Closure(): T  $action
     * @return T
     */
    private function guarded(Request $request, Closure $action): Response
    {
        try {
            return $action();
        } catch (PasskeyException $refusal) {
            $this->events->dispatch(new PasskeyRejected($refusal, $this->userId($request)));
            throw $refusal;
        }
    }

    /**
     * The digest of the sign-in that allows this account an automatic passkey now. Refuses with
     * `automatic_registration_refused` unless the deployment switched it on, the application bound
     * {@see AllowsAutomaticPasskey} and a {@see PasskeyNotifier} and the former allows it, and with
     * `invalid_request` when the account already has a passkey.
     */
    private function automaticProof(Request $request, PasskeyUser $user): string
    {
        // A passkey made without a prompt is never added unannounced: no notifier, no automatic one.
        if (config('passkey.registration.automatic') !== true || ! $this->container->bound(AllowsAutomaticPasskey::class)
            || $this->boundNotifier() === null) {
            throw PasskeyException::automaticRegistrationRefused();
        }
        $allows = $this->container->make(AllowsAutomaticPasskey::class);
        if (! $allows instanceof AllowsAutomaticPasskey) {
            error_log('passkey: configuration error: the container binding of '.AllowsAutomaticPasskey::class.' must implement it.');
            throw PasskeyException::configuration();
        }
        $account = $this->account($request);
        $proof = $account === null ? null : $allows->automaticPasskeyProof($request, $account);
        if ($proof === null || $proof === '') {
            throw PasskeyException::automaticRegistrationRefused();
        }
        if ($this->server->passkeys($user->id) !== []) {
            throw self::accountHasPasskey();
        }

        return hash('sha256', $proof);
    }

    private static function accountHasPasskey(): PasskeyException
    {
        return PasskeyException::invalidRequest('An automatic passkey is only offered to an account without passkeys.');
    }

    /** The application's notifier when it bound one in the container, else null. */
    private function boundNotifier(): ?PasskeyNotifier
    {
        if (! $this->container->bound(PasskeyNotifier::class)) {
            return null;
        }
        $notifier = $this->container->make(PasskeyNotifier::class);
        if (! $notifier instanceof PasskeyNotifier) {
            // Never register unannounced because of a wrong binding.
            error_log('passkey: configuration error: the container binding of '.PasskeyNotifier::class.' must implement it.');
            throw PasskeyException::configuration();
        }

        return $notifier;
    }

    /**
     * Tells the holder before the passkey is stored (NIST SP 800-63B-4). A notifier that fails
     * stops the registration with the same `503 unavailable` as the Firebase hub, unless
     * `passkey.registration.notifier_failure_blocks` is false; an automatic passkey is stopped even
     * then.
     */
    private function announce(PasskeyNotifier $notifier, string $userId, StoredPasskey $passkey, string $proof): void
    {
        try {
            // `session`: the library does not know how the person proved themselves; the
            // application's middleware on register/* decided that. `password-automatic`: an automatic
            // passkey, allowed by the application's AllowsAutomaticPasskey.
            $notifier->passkeyAdded($userId, $passkey, $proof);
        } catch (Throwable $failure) {
            $blocks = $proof === 'password-automatic' || config('passkey.registration.notifier_failure_blocks') !== false;
            // Only the exception class is logged: no address, no account id, no message.
            error_log('passkey: the notice of a new passkey could not be delivered ('.$failure::class.'); the passkey is '.($blocks ? 'not ' : '').'stored');
            if ($blocks) {
                throw PasskeyException::unavailable('notification');
            }
        }
    }

    private function account(Request $request): ?Authenticatable
    {
        return $this->auth->guard(config('passkey.guard'))->user();
    }

    private function userId(Request $request): ?string
    {
        $account = $this->account($request);

        return $account === null ? null : $this->users->resolve($account)->id;
    }

    private function passkeyUser(Request $request): PasskeyUser
    {
        $account = $this->account($request);
        if ($account === null) {
            // The auth middleware is misconfigured: refuse rather than act for nobody.
            abort(401);
        }

        return $this->users->resolve($account);
    }

    private static function ceremony(Request $request): string
    {
        $ceremony = $request->input('ceremony');
        if (! is_string($ceremony) || $ceremony === '') {
            throw PasskeyException::invalidRequest('The passkey request is incomplete.');
        }

        return $ceremony;
    }

    /** @return array<array-key, mixed> */
    private static function credential(Request $request): array
    {
        $credential = $request->input('credential');
        if (! is_array($credential)) {
            throw PasskeyException::invalidRequest('The passkey request is incomplete.');
        }

        return $credential;
    }
}
