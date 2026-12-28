<?php

declare(strict_types=1);

/* One process of LaravelRateLimiterTest: tries the same key on a shared file cache and prints how often it got through. */

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Jw1980\Passkey\Laravel\LaravelRateLimiter;

require __DIR__.'/../../vendor/autoload.php';

// A slow read widens the gap between reading and writing the count.
$files = new class extends Filesystem
{
    public function get($path, $lock = false): string
    {
        $contents = parent::get($path, $lock);
        usleep(3000);

        return $contents;
    }
};
$cache = new Repository(new FileStore($files, $argv[1]));
$limiter = new LaravelRateLimiter(new RateLimiter($cache), $cache);
while (microtime(true) < (float) $argv[2]) {
    usleep(200);
}
$allowed = 0;
for ($i = 0; $i < 10; $i++) {
    $allowed += $limiter->attempt('shared', 5, 900) ? 1 : 0;
}
echo $allowed;
