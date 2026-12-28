<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase\Http;

/** A rate limiter that can also say how long a caller has to wait; the hub puts that in `Retry-After`. */
interface RetryAfterRateLimiter extends RateLimiter
{
    /** Seconds until {@see RateLimiter::attempt()} with these values lets one through; 0 when it would now. */
    public function retryAfter(string $key, int $limit, int $windowSeconds): int;
}
