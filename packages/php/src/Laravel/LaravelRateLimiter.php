<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Jw1980\Passkey\Firebase\Http\RetryAfterRateLimiter;

/**
 * The hub's rate limit on Laravel's cache. It counts first and compares the count it got back, so
 * requests at the same moment cannot all pass on the same reading.
 *
 * That needs an atomic increment. The database store (a locked row in a transaction) and the Redis
 * store (`INCRBY`) have one; the **file store** reads and then writes, so it is counted under a
 * cache lock: pass the limiter's cache repository as `$cache` (the service provider does). Another
 * store without an atomic increment can undercount; do not use one for this.
 */
final class LaravelRateLimiter implements RetryAfterRateLimiter
{
    public function __construct(
        private readonly CacheRateLimiter $limiter,
        private readonly ?Repository $cache = null,
    ) {}

    public function attempt(string $key, int $limit, int $windowSeconds): bool
    {
        $key = self::key($key);
        $count = function () use ($key, $limit, $windowSeconds): bool {
            // A refused attempt is not counted and the window keeps its end.
            return ! $this->limiter->tooManyAttempts($key, $limit)
                && $this->limiter->hit($key, $windowSeconds) <= $limit;
        };
        $store = $this->cache instanceof \Illuminate\Cache\Repository ? $this->cache->getStore() : null;
        if (! $store instanceof FileStore) {
            return $count();
        }
        // A full window is refused without waiting for the lock, so a flood does not hold processes.
        if ($this->limiter->tooManyAttempts($key, $limit)) {
            return false;
        }
        try {
            return (bool) $store->lock($key.':lock', 10)->block(5, $count);
        } catch (LockTimeoutException) {
            return false;
        }
    }

    public function retryAfter(string $key, int $limit, int $windowSeconds): int
    {
        $key = self::key($key);

        return $this->limiter->tooManyAttempts($key, $limit) ? max(1, $this->limiter->availableIn($key)) : 0;
    }

    private static function key(string $key): string
    {
        return 'passkey-hub:'.hash('sha256', $key);
    }
}
