<?php
/** Local CSV consumer and independent loss-counter reader. PHP 7.0+, Linux. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
define('IMMUTION_GATE_LIBRARY_ONLY', true);
require __DIR__ . '/gate.php';

const IMMUTION_CSV_HEADER = [
    'timestamp', 'action', 'ip', 'host', 'request_uri', 'score',
    'requests', 'errors_404', 'probes', 'user_agent', 'reasons',
];

function immution_init_loss_counter($key)
{
    if (!is_int($key) || $key < 1 || $key > 0x7fffffff) {
        throw new RuntimeException('Invalid loss-counter key');
    }
    // Exclusive create: never clear a live counter or overwrite an unrelated segment.
    $epoch = random_bytes(8);
    $shm = @shmop_open($key, 'n', 0660, IMMUTION_LOSS_SIZE);
    if ($shm === false || shmop_write($shm, $epoch, 16) !== 8 || shmop_write($shm, IMMUTION_LOSS_MAGIC, 0) !== 8) {
        throw new RuntimeException('Cannot initialise loss counter (key in use or IPC unavailable)');
    }
}

function immution_loss_stats($key): array
{
    $shm = immution_loss_segment($key, 'a');
    if ($shm === false) {
        throw new RuntimeException('Loss telemetry unavailable');
    }
    $offered = $dropped = 0;
    $saturated = false;
    $groups = shmop_read($shm, IMMUTION_STAT_MAP, intdiv(IMMUTION_STAT_SLOTS, IMMUTION_STAT_GROUP));
    $size = IMMUTION_STAT_GROUP * 8;
    for ($g = 0; $g < strlen($groups); ++$g) {
        if ($groups[$g] === "\0") {
            continue;
        }
        $chunk = shmop_read($shm, IMMUTION_STAT_BASE + $g * $size, $size);
        foreach (unpack('N*', $chunk) as $index => $count) {
            if ($index % 2) {
                $offered += $count;
            } else {
                $dropped += $count;
            }
            $saturated = $saturated || $count >= 0x7fffffff;
        }
    }
    $words = unpack('Nhigh/Nlow', shmop_read($shm, 8, 8));
    $written = $words['high'] * 0x40000000 + $words['low'];
    $gap = $offered - $written - $dropped;
    return ['epoch' => bin2hex(shmop_read($shm, 16, 8)), 'offered_total' => $offered,
        'written_total' => $written, 'known_dropped_total' => $dropped,
        'unconfirmed' => !$saturated && $gap >= 0 ? $gap : null, 'saturated' => $saturated];
}

// Exactly one consumer per socket/counter pair. Preserve the tally on restart.
function immution_count_written($shm)
{
    $n = unpack('Nhigh/Nlow', shmop_read($shm, 8, 8));
    ++$n['low'];
    if ($n['low'] === 0x40000000) {
        ++$n['high'];
        $n['low'] = 0;
    }
    if (shmop_write($shm, pack('NN', $n['high'], $n['low']), 8) !== 8) {
        throw new RuntimeException('Cannot confirm completed write');
    }
}

/** No path, configuration or PHP serialisation is accepted over the socket. */
function immution_decode_event(string $packet, string $destination)
{
    if (strlen($packet) > IMMUTION_LOG_MAX) {
        return false;
    }
    $fields = explode("\0", $packet, 13);
    if (count($fields) !== 12 || array_shift($fields) !== $destination) {
        return false;
    }
    foreach ([25, 11, 45, 255, 2048, 32, 20, 20, 20, 512, 2000] as $i => $max) {
        $s = $fields[$i];
        if (strlen($s) > $max || preg_match('//u', $s) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $s)) {
            return false;
        }
    }
    if (!preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/D', $fields[0])
        || !in_array($fields[1], ['blocked', 'would_block'], true)
        || filter_var($fields[2], FILTER_VALIDATE_IP) === false
        || !is_numeric($fields[5])) {
        return false;
    }
    foreach ([6, 7, 8] as $i) {
        if (!preg_match('/^-?\d+$/D', $fields[$i])) {
            return false;
        }
    }
    foreach ([3, 4, 9, 10] as $i) {
        $fields[$i] = immution_csv_safe($fields[$i]);
    }
    return $fields;
}

function immution_csv_line(array $fields): string
{
    // Quote doubling without PHP's legacy backslash escape, including on PHP 7.0.
    foreach ($fields as &$s) {
        if (strpbrk($s, ",\" \t\r\n\\") !== false) {
            $s = '"' . str_replace('"', '""', $s) . '"';
        }
    }
    return implode(',', $fields) . "\n";
}

function immution_append_row(string $path, array $fields): bool
{
    // Reopen the configured pathname for each record (rename + create rotation).
    clearstatcache(true, $path);
    $prior = @lstat($path);
    if ($prior !== false && ($prior['mode'] & 0170000) !== 0100000) {
        return false;
    }
    $fp = @fopen($path, 'a+b');
    if ($fp === false) {
        return false;
    }
    try {
        $stat = fstat($fp);
        if (!$stat || ($stat['mode'] & 0170000) !== 0100000 || !@flock($fp, LOCK_EX | LOCK_NB)) {
            return false;
        }
        $stat = fstat($fp); // Header decision and rollback position under the same lock.
        if (!$stat || ($stat['mode'] & 0037) !== 0) {
            return false; // Never append private events to an over-permissive file.
        }
        $size = $stat['size'];
        if ($size && (fseek($fp, -1, SEEK_END) !== 0 || fread($fp, 1) !== "\n")) {
            return false; // Do not concatenate onto an incomplete last row.
        }
        $bytes = ($size ? '' : immution_csv_line(IMMUTION_CSV_HEADER)) . immution_csv_line($fields);
        if (@fwrite($fp, $bytes) !== strlen($bytes) || !@fflush($fp)) {
            // Best effort under the lock; don't retry or count a short row as delivered.
            @ftruncate($fp, $size);
            return false;
        }
        return true;
    } finally {
        fclose($fp); // also releases the lock
    }
}

function immution_serve_log(array $config)
{
    $path = $config['log_socket'];
    $output = $config['log_file'];
    if (!is_string($path) || $path === '' || $path[0] !== '/' || strlen($path) > 107
        || strpos($path, "\0") !== false || !is_string($output) || $output === ''
        || $output[0] !== '/' || strpos($output, "\0") !== false) {
        throw new RuntimeException('Configure an absolute local socket and CSV path');
    }
    $key = $config['log_loss_key'];
    if (immution_loss_segment($key, 'w') === false) {
        immution_init_loss_counter($key);
    }
    $shm = immution_loss_segment($key, 'w');
    if ($shm === false) {
        throw new RuntimeException('Loss telemetry unavailable');
    }
    umask(0027); // Newly created events.csv: 0640, also between rename and create.
    $owner = @fopen($path . '.lock', 'c');
    if ($owner === false || !flock($owner, LOCK_EX | LOCK_NB)) {
        throw new RuntimeException('Socket directory unavailable or consumer already active');
    }
    // Directory is trusted. Only the singleton owner may remove a stale socket.
    $entry = @lstat($path);
    if ($entry !== false && (($entry['mode'] & 0170000) !== 0140000 || !unlink($path))) {
        throw new RuntimeException('Socket pathname already in use');
    }
    $sock = socket_create(AF_UNIX, SOCK_DGRAM, 0);
    if ($sock === false || !socket_bind($sock, $path) || !chmod($path, 0660)) {
        throw new RuntimeException('Cannot bind local log socket');
    }
    $destination = 'IG1:' . hash('sha256', $output);
    echo "ready\n";
    while (true) {
        $n = @socket_recv($sock, $packet, IMMUTION_LOG_MAX + 1, 0);
        if ($n === false) {
            if (socket_last_error($sock) === SOCKET_EINTR) {
                continue;
            }
            throw new RuntimeException('Local receive failed');
        }
        $fields = immution_decode_event($packet ?? '', $destination);
        if ($fields !== false && immution_append_row($output, $fields)) {
            immution_count_written($shm);
        } elseif (!immution_count_event($shm, true)) {
            throw new RuntimeException('Loss telemetry unavailable');
        }
    }
}

try {
    $cmd = $argv[1] ?? '';
    if (!in_array($cmd, ['serve', 'init', 'stats'], true) || $argc > 3) {
        throw new RuntimeException('Usage: php gate-log.php serve|init|stats [gate-config.php]');
    }
    $config = immution_read_config($argv[2] ?? IMMUTION_CONFIG_FILE, true);
    if ($cmd === 'stats') {
        echo json_encode(immution_loss_stats($config['log_loss_key'])) . "\n";
    } elseif ($cmd === 'init') {
        immution_init_loss_counter($config['log_loss_key']);
    } else {
        immution_serve_log($config);
    }
} catch (Throwable $err) {
    fwrite(STDERR, 'gate-log: ' . $err->getMessage() . "\n");
    exit(1);
}
