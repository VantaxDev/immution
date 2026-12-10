<?php
/** CLI-only synthetic request. Status at shutdown also captures the gate's exit on 403. */
declare(strict_types=1);
$_SERVER = json_decode($argv[2], true);
http_response_code(200);
if (isset($argv[3])) {
    set_error_handler(function ($severity, $message) {
        throw new ErrorException($message, 0, $severity);
    });
}
$start = microtime(true);
register_shutdown_function(function () use ($start) {
    fprintf(STDERR, "%d %d\n", http_response_code(), round((microtime(true) - $start) * 1000000));
});
require $argv[1];
echo "APPLICATION_REACHED\n";
