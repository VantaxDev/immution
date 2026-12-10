<?php
/**
 * Immution PHP gate (PHP 7.0+).
 *
 * Loaded with auto_prepend_file. The gate only reads state produced by the
 * daemon. It defaults to monitor mode: events are logged but requests are not
 * blocked until the administrator explicitly changes the mode to "block".
 */

declare(strict_types=1);

const IMMUTION_CONFIG_FILE = '/etc/immution/gate-config.php';

/** @return array<string,mixed> */
function immution_config(): array
{
    static $config = null;
    if ($config === null) {
        $config = immution_read_config(IMMUTION_CONFIG_FILE, false);
    }
    return $config;
}

/** @return array<string,mixed> */
function immution_read_config(string $file, bool $strict): array
{
    $defaults = [
        'enabled' => true,
        'mode' => 'monitor',
        'runtime_dir' => '/run/immution',
        'log_enabled' => true,
        'log_file' => '/var/log/immution/events.csv',
        'log_socket' => '/run/immution-gate-log/events.sock',
        'log_loss_key' => 0x494d4701,
        'whitelist' => [],
        'exclude_paths' => [
            '#^/api/health(?:/|$)#',
            '#^/cron(?:/|$)#',
        ],
    ];

    $loaded = [];
    if (is_file($file) && is_readable($file)) {
        try {
            $value = require $file;
            if (is_array($value)) {
                $loaded = $value;
            } elseif ($strict) {
                throw new RuntimeException('Invalid gate configuration');
            }
        } catch (Throwable $error) {
            if ($strict) {
                throw $error;
            }
            // A broken optional config must not take down every PHP request.
            $loaded = [];
        }
    } elseif ($strict) {
        throw new RuntimeException('Gate configuration unavailable');
    }

    $config = array_replace($defaults, $loaded);
    if (!in_array($config['mode'], ['monitor', 'block'], true)) {
        $config['mode'] = 'monitor';
    }
    if (!is_array($config['whitelist'])) {
        $config['whitelist'] = [];
    }
    if (!is_array($config['exclude_paths'])) {
        $config['exclude_paths'] = [];
    }
    return $config;
}

/** @return string|null */
function immution_client_ip()
{
    // Do not trust client-controlled forwarding headers here. When Apache is
    // behind a reverse proxy/CDN, configure mod_remoteip so REMOTE_ADDR and the
    // first field in the access log contain the same effective client IP.
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return null;
    }
    // Match Python ipaddress spelling, including mapped IPv6 (hex tail).
    $canonical = inet_ntop(inet_pton($ip));
    if (strpos($canonical, ':') !== false && strpos($canonical, '.') !== false) {
        $bytes = unpack('n8', inet_pton($ip));
        $canonical = substr($canonical, 0, strrpos($canonical, ':') + 1) . dechex($bytes[7]) . ':' . dechex($bytes[8]);
    }
    return $canonical;
}

function immution_ip_filename(string $ip): string
{
    return str_replace(':', '_', $ip) . '.json';
}

function immution_ip_in_cidr(string $ip, string $cidr): bool
{
    if (strpos($cidr, '/') === false) {
        return false;
    }
    list($network, $prefixText) = explode('/', $cidr, 2);
    if (!ctype_digit($prefixText)) {
        return false;
    }

    $ipBytes = @inet_pton($ip);
    $networkBytes = @inet_pton($network);
    if ($ipBytes === false || $networkBytes === false || strlen($ipBytes) !== strlen($networkBytes)) {
        return false;
    }

    $prefix = (int)$prefixText;
    $totalBits = strlen($ipBytes) * 8;
    if ($prefix < 0 || $prefix > $totalBits) {
        return false;
    }

    $wholeBytes = intdiv($prefix, 8);
    $remainingBits = $prefix % 8;
    if ($wholeBytes > 0 && substr($ipBytes, 0, $wholeBytes) !== substr($networkBytes, 0, $wholeBytes)) {
        return false;
    }
    if ($remainingBits === 0) {
        return true;
    }

    $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
    return (ord($ipBytes[$wholeBytes]) & $mask) === (ord($networkBytes[$wholeBytes]) & $mask);
}

/** @param array<int,string> $entries */
function immution_is_whitelisted(string $ip, array $entries): bool
{
    foreach ($entries as $entry) {
        if (!is_string($entry)) {
            continue;
        }
        if (@inet_pton($ip) === @inet_pton($entry) || (strpos($entry, '/') !== false && immution_ip_in_cidr($ip, $entry))) {
            return true;
        }
    }
    return false;
}

/** @param array<int,string> $patterns */
function immution_is_excluded_path(array $patterns): bool
{
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    $path = parse_url($uri, PHP_URL_PATH) ?: '/';
    foreach ($patterns as $pattern) {
        if (is_string($pattern) && @preg_match($pattern, $path) === 1) {
            return true;
        }
    }
    return false;
}

/** @return array<string,mixed>|null */
function immution_load_state(string $ip, string $runtimeDir)
{
    $path = rtrim($runtimeDir, '/') . '/' . immution_ip_filename($ip);
    if (!is_file($path) || !is_readable($path)) {
        return null;
    }
    $content = @file_get_contents($path);
    if ($content === false) {
        return null;
    }
    $data = json_decode($content, true);
    // A stopped daemon must not leave a permanent ban. Fail open for old or
    // malformed records; this TTL mirrors SCORE_TTL in src/immution.py.
    if (!is_array($data) || !isset($data['updated']) || !is_numeric($data['updated'])) {
        return null;
    }
    $age = time() - (float)$data['updated'];
    return $age >= -60 && $age <= 3600 ? $data : null;
}

// Wire v1: version and eleven NUL-separated, control-free UTF-8 fields.
// The limits are in bytes, not characters; bound copies before sanitising.
const IMMUTION_LOG_MAX = 6144;
const IMMUTION_LOSS_MAGIC = "IMLOSS1!";
const IMMUTION_STAT_SLOTS = 4194304; // Linux PID_MAX_LIMIT (exclusive).
const IMMUTION_STAT_GROUP = 1024;
const IMMUTION_STAT_MAP = 24; // magic, completed writes, counter epoch; then one byte per group.
const IMMUTION_STAT_BASE = 8192; // page-aligned counters, demand-paged across all workers.
const IMMUTION_LOSS_SIZE = IMMUTION_STAT_BASE + 8 * IMMUTION_STAT_SLOTS;

function immution_log_text($value, int $limit): string
{
    if (!is_string($value)) {
        return '';
    }
    $text = preg_replace('/[\x00-\x1f\x7f]/', '', substr($value, 0, $limit));
    // A byte cap can split the last UTF-8 character. Never emit invalid CSV text.
    for ($i = 0; $i <= 3; ++$i) {
        if (preg_match('//u', $text) === 1) {
            return $text;
        }
        $text = substr($text, 0, -1);
    }
    return '';
}

function immution_csv_safe(string $value): string
{
    if ($value !== '' && in_array($value[0], ['=', '+', '-', '@'], true)) {
        return "'" . $value;
    }
    return $value;
}

/** Attach only to an independently provisioned counter. No creation, lock or log I/O. */
function immution_loss_segment($key, string $access)
{
    if (!is_int($key) || $key < 1 || $key > 0x7fffffff || !function_exists('shmop_open')) {
        return false;
    }
    $shm = @shmop_open($key, $access, 0, 0);
    return $shm !== false && shmop_size($shm) === IMMUTION_LOSS_SIZE
        && shmop_read($shm, 0, 8) === IMMUTION_LOSS_MAGIC ? $shm : false;
}

// Two monotone u31 counters per PID: offers and definite drops. No shared
// read/modify/write between simultaneously executing FPM/prefork processes.
function immution_count_event($shm, bool $drop): bool
{
    try {
        $pid = getmypid();
        if ($shm === false || $pid < 1 || $pid >= IMMUTION_STAT_SLOTS) {
            return false;
        }
        // Marking the same byte is idempotent. A stats read need not fault in
        // untouched pages for every possible Linux PID.
        $group = IMMUTION_STAT_MAP + intdiv($pid, IMMUTION_STAT_GROUP);
        if (shmop_read($shm, $group, 1) === "\0" && shmop_write($shm, "\1", $group) !== 1) {
            return false;
        }
        $offset = IMMUTION_STAT_BASE + 8 * $pid + ($drop ? 4 : 0);
        $count = unpack('Nn', shmop_read($shm, $offset, 4))['n'];
        return $count >= 0x7fffffff || shmop_write($shm, pack('N', $count + 1), $offset) === 4;
    } catch (Throwable $ignored) {
        return false;
    }
}

function immution_event_packet(string $action, string $ip, array $data, string $file): string
{
    $parts = [];
    if (isset($data['reasons']) && is_array($data['reasons'])) {
        foreach (array_slice($data['reasons'], 0, 5) as $reason) {
            $parts[] = immution_log_text($reason, 2000);
        }
    }
    return implode("\0", [
        'IG1:' . hash('sha256', $file), gmdate('c'), $action, $ip,
        immution_log_text($_SERVER['HTTP_HOST'] ?? '', 255),
        immution_log_text($_SERVER['REQUEST_URI'] ?? '', 2048),
        (string)round((float)($data['score'] ?? 0), 2),
        (string)(int)($data['requests'] ?? 0),
        (string)(int)($data['errors_404'] ?? 0),
        (string)(int)($data['probes'] ?? 0),
        immution_log_text($_SERVER['HTTP_USER_AGENT'] ?? '', 512),
        immution_log_text(implode(' | ', $parts), 2000),
    ]);
}

/** Best effort. One local datagram, no retry/ACK, file fallback or deferred PHP work. */
function immution_log_event(string $action, string $ip, array $data, array $config)
{
    if (empty($config['log_enabled'])) {
        return;
    }
    $shm = false;
    try {
        $shm = immution_loss_segment($config['log_loss_key'] ?? null, 'w');
        immution_count_event($shm, false);
    } catch (Throwable $ignored) {
        // Loss telemetry is independent; still try to deliver the event.
    }
    try {
        $path = $config['log_socket'] ?? null;
        $file = $config['log_file'] ?? null;
        if (is_string($file) && $file !== '' && $file[0] === '/' && strlen($file) <= 4095
            && is_string($path) && $path !== ''
            && $path[0] === '/' && strlen($path) <= 107 && strpos($path, "\0") === false) {
            $packet = immution_event_packet($action, $ip, $data, $file);
            $n = strlen($packet);
            if ($n <= IMMUTION_LOG_MAX) {
                $sock = @socket_create(AF_UNIX, SOCK_DGRAM, 0);
                if ($sock !== false && @socket_set_nonblock($sock)
                    && @socket_sendto($sock, $packet, $n, MSG_DONTWAIT, $path) === $n) {
                    return;
                }
            }
        }
    } catch (Throwable $ignored) {
        // Includes unavailable socket functions and warnings promoted to exceptions.
    }
    immution_count_event($shm, true);
}

function immution_language(): string
{
    $language = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? 'en';
    return is_string($language) && stripos($language, 'it') === 0 ? 'it' : 'en';
}

function immution_show_block_page()
{
    http_response_code(403);
    header('Cache-Control: no-store, max-age=0');
    header('Content-Type: text/html; charset=UTF-8');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');

    $italian = immution_language() === 'it';
    $title = $italian ? 'Accesso temporaneamente limitato' : 'Access temporarily limited';
    $message = $italian
        ? 'Il sistema ha rilevato una sequenza di richieste anomala. Attendi qualche minuto e riprova.'
        : 'The system detected an unusual request pattern. Wait a few minutes and try again.';
    $retry = $italian ? 'Riprova' : 'Try again';
    ?>
<!doctype html>
<html lang="<?= $italian ? 'it' : 'en' ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="robots" content="noindex,nofollow">
    <title><?= htmlspecialchars($title, ENT_QUOTES, 'UTF-8') ?></title>
    <style>
        :root { color-scheme: dark; }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
               background: #111827; color: #f9fafb; font: 16px/1.55 system-ui, sans-serif; }
        main { width: min(560px, 100%); padding: 36px; border: 1px solid #374151;
               border-radius: 14px; background: #1f2937; }
        h1 { margin: 0 0 12px; font-size: 1.65rem; }
        p { margin: 0 0 24px; color: #d1d5db; }
        a { color: #86efac; font-weight: 700; }
    </style>
</head>
<body>
<main>
    <h1><?= htmlspecialchars($title, ENT_QUOTES, 'UTF-8') ?></h1>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
    <a href=""><?= htmlspecialchars($retry, ENT_QUOTES, 'UTF-8') ?></a>
</main>
</body>
</html>
    <?php
    exit;
}

if (PHP_SAPI === 'cli' && defined('IMMUTION_GATE_LIBRARY_ONLY') && IMMUTION_GATE_LIBRARY_ONLY === true) {
    return;
}

$config = immution_config();
if (empty($config['enabled']) || immution_is_excluded_path($config['exclude_paths'])) {
    return;
}

$ip = immution_client_ip();
if ($ip === null || $ip === '::1' || strncmp($ip, '127.', 4) === 0) {
    return;
}
if (immution_is_whitelisted($ip, $config['whitelist'])) {
    return;
}

$state = immution_load_state($ip, (string)$config['runtime_dir']);
if ($state === null || empty($state['banned'])) {
    return;
}

$monitorOnly = $config['mode'] !== 'block';
immution_log_event($monitorOnly ? 'would_block' : 'blocked', $ip, $state, $config);
if ($monitorOnly) {
    return;
}

immution_show_block_page();
