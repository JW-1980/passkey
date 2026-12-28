<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Jw1980\Passkey\Firebase\CurlHttpClient;
use Jw1980\Passkey\Firebase\FirebaseException;
use PHPUnit\Framework\TestCase;

final class CurlHttpClientTest extends TestCase
{
    /** PK-12: plain http only where it is asked for (the emulator). */
    public function test_plain_http_is_refused_unless_it_is_allowed(): void
    {
        if (! function_exists('curl_init')) {
            self::markTestSkipped('ext-curl is not installed.');
        }
        $router = (string) tempnam(sys_get_temp_dir(), 'router');
        file_put_contents($router, '<?php echo "served";');
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertNotFalse($socket);
        $address = (string) stream_socket_get_name($socket, false);
        fclose($socket);
        $server = proc_open([PHP_BINARY, '-S', $address, $router], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        self::assertNotFalse($server);
        try {
            $url = "http://{$address}/";
            $allowed = null;
            for ($i = 0; $i < 100 && $allowed === null; $i++) {
                try {
                    $allowed = (new CurlHttpClient(2, allowHttp: true))->request('GET', $url);
                } catch (FirebaseException) {
                    usleep(50_000);
                }
            }
            self::assertSame('served', $allowed?->body);
            try {
                (new CurlHttpClient(2))->request('GET', $url);
                self::fail('plain http was used without permission');
            } catch (FirebaseException $failure) {
                self::assertSame(FirebaseException::UNAVAILABLE, $failure->errorCode);
            }
        } finally {
            proc_terminate($server);
            proc_close($server);
            unlink($router);
        }
    }

    /**
     * PK-12: curl already refuses old TLS on many systems, so a connection cannot show that the
     * minimum is set; the options handed to curl are checked instead.
     */
    public function test_tls_1_2_is_the_lowest_version_curl_is_given(): void
    {
        if (! function_exists('curl_init')) {
            self::markTestSkipped('ext-curl is not installed.');
        }
        $options = (new \ReflectionMethod(CurlHttpClient::class, 'options'))->invoke(new CurlHttpClient, 'GET', []);

        self::assertIsArray($options);
        self::assertSame(CURL_SSLVERSION_TLSv1_2, $options[CURLOPT_SSLVERSION]);
        self::assertSame(CURLPROTO_HTTPS, $options[CURLOPT_PROTOCOLS]);
        self::assertArrayNotHasKey(CURLOPT_SSL_VERIFYPEER, $options);
        self::assertArrayNotHasKey(CURLOPT_SSL_VERIFYHOST, $options);
    }

    public function test_an_empty_method_is_a_configuration_error(): void
    {
        if (! function_exists('curl_init')) {
            self::markTestSkipped('ext-curl is not installed.');
        }

        try {
            (new CurlHttpClient)->request('', 'https://example.test/');
            self::fail('an empty method must be refused before curl is called');
        } catch (FirebaseException $failure) {
            self::assertSame(FirebaseException::CONFIGURATION, $failure->errorCode);
        }
    }
}
