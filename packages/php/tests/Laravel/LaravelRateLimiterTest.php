<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Closure;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Carbon;
use Jw1980\Passkey\Laravel\LaravelRateLimiter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LaravelRateLimiterTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/limiter-'.bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();
        (new Filesystem)->deleteDirectory($this->directory);
    }

    private function limiter(string $store): LaravelRateLimiter
    {
        $cache = new Repository($store === 'file' ? new FileStore(new Filesystem, $this->directory) : new ArrayStore);

        return new LaravelRateLimiter(new RateLimiter($cache), $cache);
    }

    /** Another request comes in between two cache operations of this one. */
    public function test_an_attempt_in_the_middle_of_another_does_not_slip_through(): void
    {
        $store = new class extends ArrayStore
        {
            public ?Closure $meanwhile = null;

            public function get($key): mixed
            {
                $value = parent::get($key);
                if ($this->meanwhile !== null) {
                    [$run, $this->meanwhile] = [$this->meanwhile, null];
                    $run();
                }

                return $value;
            }
        };
        $limiter = new LaravelRateLimiter(new RateLimiter(new Repository($store)));
        $allowed = [];
        $store->meanwhile = function () use ($limiter, &$allowed): void {
            $allowed[] = $limiter->attempt('key', 1, 60);
        };
        $allowed[] = $limiter->attempt('key', 1, 60);

        self::assertNull($store->meanwhile, 'the second attempt ran');
        self::assertCount(1, array_filter($allowed), 'one of the two');
    }

    /** The file store increments by reading and writing: processes at the same moment need a lock. */
    public function test_processes_on_a_file_cache_get_exactly_the_limit(): void
    {
        $start = (string) (microtime(true) + 1.5);
        $processes = [];
        for ($i = 0; $i < 20; $i++) {
            $process = proc_open([PHP_BINARY, __DIR__.'/../Support/limiter-worker.php', $this->directory, $start], [1 => ['pipe', 'w']], $pipes);
            self::assertNotFalse($process);
            $processes[] = [$process, $pipes[1]];
        }
        $allowed = 0;
        foreach ($processes as [$process, $output]) {
            $text = (string) stream_get_contents($output);
            self::assertMatchesRegularExpression('/^\d+$/', $text);
            $allowed += (int) $text;
            fclose($output);
            self::assertSame(0, proc_close($process));
        }

        self::assertSame(5, $allowed);
    }

    public function test_a_full_window_is_refused_without_waiting_for_the_lock(): void
    {
        $limiter = $this->limiter('file');
        self::assertTrue($limiter->attempt('key', 1, 60));
        $held = (new FileStore(new Filesystem, $this->directory))->lock('passkey-hub:'.hash('sha256', 'key').':lock', 30);
        self::assertTrue($held->get(), 'the key names the lock the limiter takes');
        $start = microtime(true);

        self::assertFalse($limiter->attempt('key', 1, 60));
        self::assertLessThan(2.0, microtime(true) - $start);
    }

    /** @return iterable<string, array{string}> */
    public static function stores(): iterable
    {
        yield 'array' => ['array'];
        yield 'file' => ['file'];
    }

    #[DataProvider('stores')]
    public function test_refused_attempts_do_not_lengthen_the_window(string $store): void
    {
        Carbon::setTestNow('2026-12-28 10:00:00');
        $limiter = $this->limiter($store);
        self::assertTrue($limiter->attempt('key', 2, 60));
        self::assertTrue($limiter->attempt('key', 2, 60));
        self::assertSame(0, $limiter->retryAfter('other', 2, 60));
        foreach ([30, 59] as $second) {
            Carbon::setTestNow(Carbon::parse('2026-12-28 10:00:00')->addSeconds($second));
            self::assertFalse($limiter->attempt('key', 2, 60));
            self::assertSame(60 - $second, $limiter->retryAfter('key', 2, 60));
        }
        Carbon::setTestNow('2026-12-28 10:01:01');

        self::assertTrue($limiter->attempt('key', 2, 60));
    }
}
