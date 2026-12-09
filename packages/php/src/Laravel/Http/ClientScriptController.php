<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Http;

use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * Serves the drop-in browser script (`window.Passkey`) that ships with the package, so that a page
 * needs one script tag and no JavaScript build. The file is public and the same for everyone: the
 * route has no session, no sign-in and no rate limit, and browsers and proxies may cache it.
 */
final class ClientScriptController
{
    /** The prebuilt script; built from packages/js with `npm run build:dropin`. */
    public const PATH = __DIR__.'/../../../resources/dist/passkey.js';

    public const MAX_AGE = 3600;

    public function __invoke(Request $request): Response
    {
        $script = is_file(self::PATH) ? file_get_contents(self::PATH) : false;
        if ($script === false) {
            abort(404);
        }

        $response = new Response($script, 200, [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'X-Content-Type-Options' => 'nosniff',
        ]);
        // A strong validator: the hash of exactly the bytes that are sent.
        $response->setEtag(hash('sha256', $script));
        $response->setPublic();
        $response->setMaxAge(self::MAX_AGE);
        // Answers 304 without a body when If-None-Match names this version.
        $response->isNotModified($request);

        return $response;
    }
}
