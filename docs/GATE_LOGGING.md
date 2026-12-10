# Gate event delivery

A decision does not require a log receipt. A fresh ban still produces HTTP 403
in block mode and lets the application run in monitor mode. With logging
disabled, or when no event is due, there is no handoff or counter update. This
change does not alter scoring, freshness, exclusions or the block page. It
removes an availability dependency; it is not evidence of the cause of an outage.

## Request and writer

The PHP gate makes **one** nonblocking AF_UNIX datagram send (nonblocking fd and
MSG_DONTWAIT). No wait for space, retry, disk spool, acknowledgement, child
process or shutdown callback. It never opens the CSV. An event is at most
6,144 bytes; header/reason processing is capped before copying. The Linux
socket backlog is finite (for these unconnected senders, at most
net.unix.max_dgram_qlen + 1 queued datagrams). There is no userspace queue.
One writer processes one packet at a time. This bounds logger memory and
removes application-level waits on the log sink, not all OS scheduling/page
faults or the gate’s existing configuration/state reads.

The CLI writer reopens the configured absolute CSV path for every row, takes
a nonblocking exclusive lock and checks size **under** that lock. An empty
generation gets exactly one header. A short write or failed flush is counted
as a loss; the writer attempts to undo the partial append under the lock and
won’t append to an unterminated tail. A racing rename may put the already-open
record in the old file; subsequent opens use the replacement. No HUP or
copytruncate is needed. The shipped rename/create rotation, 0640 files,
eleven columns, UTC event timestamp, actions and formula-prefix neutralisation
remain. CSV quotes are doubled, including next to literal backslashes. Control
bytes are removed and text is byte-capped without emitting broken UTF-8.
As before, a successful flush is **not** fsync or a guarantee against power loss.

## Configuration and compatibility

Existing monitor/block, log_enabled and log_file settings remain meaningful.
Use a writable **regular file** in a restricted directory, normally
/var/log/immution/events.csv. Newly created files are 0640; fix over-permissive
existing files before use. Keep the datagram socket in a trusted **local tmpfs**
directory (default /run/immution-gate-log/events.sock), not on the log volume
or a network mount. Only trusted producer identities may access it. The
packet identifies the intended sink by digest, never by a writable path.
If producer and writer disagree on the destination, the writer drops and
counts the event rather than writing to the wrong log.

Linux, NTS PHP 7.0+ with sockets and shmop in both the emitting SAPI and CLI.
The supported producer models here are PHP-FPM workers and mod_php/prefork, not
concurrent PHP threads sharing a PID. The packaged writer is an unprivileged
www-data companion of immution.service, not a dependency for gate enforcement.
Do **not** replace just gate.php on a system expecting events.csv: the matching
writer and counter are necessary. The existing installer still does not
configure FPM pools. For a manually managed pool, verify the web SAPI modules,
socket traversal/write permissions, SysV segment group access, common IPC
**and PID** namespaces, and the writer’s file permissions/sandbox. Do not
grant general access to the state directory or make the log world-writable.

Use one config, socket, unique positive log_loss_key and single consumer per
sink/trust domain. Multiple pools for the same sink can share them. No
client-supplied filename is opened. The writer reads its config at start:
coordinate a writer restart when changing the destination, socket or counter.
For a planned change, initialise/check the new counter before activating a
producer. Command forms (CLI, as the appropriate local identity):

    php gate-log.php init  /path/to/gate-config.php
    php gate-log.php serve /path/to/gate-config.php
    php gate-log.php stats /path/to/gate-config.php

Init is an exclusive first-time operation. Serve will initialise an absent
counter, reuses a matching one, and refuses an occupied incompatible key.
Stats is read-only and needs neither the socket, writer, nor CSV.

## Read the loss counter

- **offered_total**: eligible requests that entered the handoff with working accounting.
- **written_total**: complete CSV appends confirmed by the consumer.
- **known_dropped_total**: definite failures, at the producer (e.g. no listener,
  unavailable sockets, full mailbox) or consumer (e.g. invalid packet, lock
  contention, invalid output, short write). No synchronously logged fallback.
- **unconfirmed** = offers minus writes minus known drops, when representable.
  During activity it includes queued/in-flight work. After draining, a gap may
  reflect a dead worker or discarded datagrams. A crash between append and
  counter update is ambiguous: do not call the gap a verified loss or replay
  it automatically. Observations across live processes are not atomic.
- Scrape deltas only within one **epoch**. A saturated per-PID counter is a
  lower bound; a negative/unreliable reconciliation is null, not zero.
  If the segment cannot be read, stats exits nonzero. A producer with broken
  shmop/permissions cannot record its own loss; no exact loss guarantee is
  possible then. Check accounting **from the actual producer SAPI** before
  relying on it; CLI health alone is not proof.

The independent 0660 SysV shared-memory segment contains counts, not event
payloads. Each Linux PID has disjoint offer/drop slots, so ordinary concurrent
workers neither lock nor overwrite each other; PID reuse continues the count.
It reserves **32 MiB + 8 KiB per sink**, shared, not per request. Pages are
demand-paged; the reader consults a fixed group map before scanning. Counters
survive writer stops/restarts but not IPC namespace removal or reboot. They
are operational telemetry, not a tamper-proof audit trail. On retirement,
detach **all** producers (including manual FPM configuration), stop the writer,
and retain a final stats snapshot. If reclaiming the segment before reboot,
verify its IPC namespace, key, owner and size with ipcs before removing that
specific segment; a writer restart or log rotation must never clear it.

## Offline verification

    python3 tests/acceptance/gate_logging.py
    php tests/test_php_gate.php

The fixture creates private buffers, output and IPC; it does not send HTTP or
start Apache/FPM. Printed p95/p99 are CLI gate times on ordinary synthetic
requests, not pool capacity, a hard deadline or production latency.
