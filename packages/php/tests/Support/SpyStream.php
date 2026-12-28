<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Support;

/** A `spy://` file system that records what was done to it, and under which umask. */
final class SpyStream
{
    /** @var list<string> */
    public static array $log = [];

    /** @var resource|null */
    public $context;

    public function stream_open(string $path, string $mode): bool
    {
        self::$log[] = sprintf('open %s umask %04o', $mode, umask());

        return true;
    }

    public function stream_write(string $data): int
    {
        self::$log[] = 'write';

        return strlen($data);
    }

    public function stream_close(): void {}

    public function stream_flush(): bool
    {
        return true;
    }

    public function stream_metadata(string $path, int $option, mixed $value): bool
    {
        if ($option === STREAM_META_ACCESS && is_int($value)) {
            self::$log[] = sprintf('chmod %04o', $value);
        }

        return true;
    }

    public function rename(string $from, string $to): bool
    {
        self::$log[] = 'rename';

        return true;
    }

    public function unlink(string $path): bool
    {
        return true;
    }
}
