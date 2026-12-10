<?php
/** PHP 7.0-compatible smoke tests for the supported request gate. */

declare(strict_types=1);

function immution_test_assert($condition, $message)
{
    if ($condition) {
        return;
    }
    fwrite(STDERR, "FAIL: " . $message . PHP_EOL);
    exit(1);
}

$_SERVER = [
    'REMOTE_ADDR' => '192.0.2.10',
    'HTTP_CF_CONNECTING_IP' => '198.51.100.99',
    'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
    'REQUEST_URI' => '/ordinary-page?value=1',
    'HTTP_HOST' => 'example.test',
    'HTTP_USER_AGENT' => 'Immution compatibility test',
    'HTTP_ACCEPT_LANGUAGE' => 'en',
];

define('IMMUTION_GATE_LIBRARY_ONLY', true);
require __DIR__ . '/../src/gate.php';

immution_test_assert(immution_client_ip() === '192.0.2.10', 'forwarding headers must not replace REMOTE_ADDR');
immution_test_assert(immution_ip_filename('2001:db8::1') === '2001_db8__1.json', 'IPv6 state filename');
immution_test_assert(immution_ip_in_cidr('192.0.2.25', '192.0.2.0/24'), 'IPv4 CIDR match');
immution_test_assert(!immution_ip_in_cidr('192.0.3.25', '192.0.2.0/24'), 'IPv4 CIDR mismatch');
immution_test_assert(immution_ip_in_cidr('2001:db8::25', '2001:db8::/32'), 'IPv6 CIDR match');
immution_test_assert(!immution_ip_in_cidr('2001:db9::25', '2001:db8::/32'), 'IPv6 CIDR mismatch');
immution_test_assert(!immution_ip_in_cidr('192.0.2.25', '192.0.2.0/129'), 'invalid CIDR prefix');
immution_test_assert(
    immution_is_whitelisted('2001:db8::25', ['192.0.2.10', '2001:db8::/32']),
    'CIDR whitelist'
);
immution_test_assert(immution_csv_safe('=2+2') === "'=2+2", 'CSV formula prefix');

// Both runtimes must resolve equivalent IPv6 spellings to the same file.
$_SERVER['REMOTE_ADDR'] = '2001:0DB8:0000:0000:0000:0000:0000:0001';
immution_test_assert(immution_client_ip() === '2001:db8::1', 'IPv6 canonicalization');
$_SERVER['REMOTE_ADDR'] = '::ffff:192.0.2.10';
immution_test_assert(immution_client_ip() === '::ffff:c000:20a', 'mapped IPv6 matches Python');
immution_test_assert(immution_is_whitelisted('2001:db8::1', ['2001:0db8:0:0:0:0:0:1']), 'exact IPv6 whitelist equivalence');

$runtime = sys_get_temp_dir() . '/immution-state-' . uniqid();
mkdir($runtime, 0700);
$stateFile = $runtime . '/192.0.2.10.json';
foreach ([
    ['record' => ['banned' => true, 'updated' => time()], 'valid' => true],
    ['record' => ['banned' => true, 'updated' => time() - 3601], 'valid' => false],
    ['record' => ['banned' => true], 'valid' => false],
    ['record' => ['banned' => true, 'updated' => time() + 120], 'valid' => false],
] as $case) {
    file_put_contents($stateFile, json_encode($case['record']));
    immution_test_assert((immution_load_state('192.0.2.10', $runtime) !== null) === $case['valid'], 'state freshness');
}
unlink($stateFile);
rmdir($runtime);

// The single-file gate emits one bounded datagram; only the separate writer opens CSV.
$dir = sys_get_temp_dir() . '/immution-socket-' . uniqid();
mkdir($dir, 0700);
$path = $dir . '/events.sock';
$socket = socket_create(AF_UNIX, SOCK_DGRAM, 0);
immution_test_assert(socket_bind($socket, $path), 'private fixture socket');
socket_set_nonblock($socket);
$_SERVER['HTTP_HOST'] = 'example.test';
immution_log_event('would_block', '192.0.2.10', ['reasons' => ['ordinary note']],
    ['log_enabled' => true, 'log_file' => $dir . '/events.csv', 'log_socket' => $path]);
$n = socket_recv($socket, $packet, IMMUTION_LOG_MAX + 1, 0);
immution_test_assert($n > 0 && $n <= IMMUTION_LOG_MAX, 'bounded local record');
$fields = explode("\0", $packet);
immution_test_assert(count($fields) === 12 && $fields[0] === 'IG1:' . hash('sha256', $dir . '/events.csv') &&
    $fields[2] === 'would_block' && $fields[11] === 'ordinary note', 'packet schema');
immution_test_assert(!file_exists($dir . '/events.csv'), 'producer never creates the CSV');
socket_close($socket);
unlink($path);
rmdir($dir);

fwrite(STDOUT, 'PHP gate smoke test passed on PHP ' . PHP_VERSION . PHP_EOL);
