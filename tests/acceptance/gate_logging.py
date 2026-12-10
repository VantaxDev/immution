"""Private, bounded CLI/AF_UNIX fixtures. No HTTP, real services, accounts or logs."""
import base64
from concurrent.futures import ThreadPoolExecutor
import csv
import fcntl
import json
import math
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from local_gate_log import LocalGateLog, ROOT

HERE = Path(__file__).resolve().parent
HEADER = 'timestamp action ip host request_uri score requests errors_404 probes user_agent reasons'.split()
IP = '192.0.2.22'
METRICS = {}


def php_config(path, settings):
    payload = base64.b64encode(json.dumps(settings).encode()).decode('ascii')
    path.write_text("<?php return json_decode(base64_decode('" + payload + "'), true);\n")


def sample(label, times):
    times = sorted(times)
    METRICS[label] = dict(n=len(times), p95_us=times[math.ceil(.95 * len(times)) - 1],
                          p99_us=times[math.ceil(.99 * len(times)) - 1])


class GateLogging(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='ig-')
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.log = LocalGateLog(self.temp)
        self.events = self.temp / 'custom-events.csv'
        self.runtime = self.temp / 'state'
        self.runtime.mkdir()
        self.state = self.runtime / (IP + '.json')
        self.record = dict(banned=True, updated=time.time(), score=42.25, requests=9,
                           errors_404=0, probes=0, reasons=['ordinary "note"', 'test, only'])
        self.state.write_text(json.dumps(self.record))
        self.base = dict(self.log.settings, runtime_dir=str(self.runtime), log_file=str(self.events))
        php_config(self.log.config, self.base)
        self.source = (ROOT / 'src/gate.php').read_text()
        self.gates = {mode: self.gate(mode, dict(mode=mode)) for mode in ('block', 'monitor')}
        self.gate('library', {}, 'gate.php')
        shutil.copyfile(str(HERE / 'gate_decision.php'), str(self.temp / 'request.php'))
        self.log.init()
        self.addCleanup(self.log.close)

    def gate(self, name, overrides, filename=None):
        config = self.temp / (name + '-config.php')
        php_config(config, dict(self.base, **overrides))
        old = "const IMMUTION_CONFIG_FILE = '/etc/immution/gate-config.php';"
        self.assertEqual(self.source.count(old), 1)
        p = self.temp / (filename or name + '-gate.php')
        p.write_text(self.source.replace(old, "const IMMUTION_CONFIG_FILE = '" + str(config) + "';"))
        return p

    def request(self, mode, seq=0, gate=None, expected=None, extra=(), strict=False, **fields):
        server = dict(REMOTE_ADDR=IP, REQUEST_URI='/guide/{}'.format(seq),
                      HTTP_HOST='docs.example.test', HTTP_USER_AGENT='Reader "A", section \\B')
        server.update(fields)
        command = self.log.php + list(extra) + [str(self.temp / 'request.php'),
                                                str(gate or self.gates[mode]), json.dumps(server)]
        if strict:
            command.append('throw-on-warning')
        r = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
        self.assertEqual(r.returncode, 0, r.stderr)
        status, us = map(int, r.stderr.split())
        expected = expected or (403 if mode == 'block' else 200)
        self.assertEqual(status, expected)
        if expected == 403:
            self.assertIn(b'Access temporarily limited', r.stdout)
            self.assertNotIn(b'APPLICATION_REACHED', r.stdout)
        else:
            self.assertEqual(r.stdout, b'APPLICATION_REACHED\n')
        return us

    def rows(self, path):
        with path.open(newline='', encoding='utf-8') as f:
            records = list(csv.reader(f, strict=True))
        self.assertEqual(records[0], HEADER)
        self.assertEqual(records.count(HEADER), 1)
        self.assertTrue(all(len(row) == len(HEADER) for row in records))
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        return [dict(zip(HEADER, values)) for values in records[1:]]

    def test_absent_receiver_and_concurrent_independent_drops(self):
        # Four ordinary PHP CLI processes at a time; no slow/locked legacy gate.
        def one(i):
            return self.request(('monitor', 'block')[i % 2], i, strict=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            elapsed = list(pool.map(one, range(100)))
        sample('absent_consumer', elapsed)
        self.log.wait(offered_total=100, written_total=0, known_dropped_total=100,
                      unconfirmed=0, saturated=False)
        self.assertFalse(self.events.exists())
        self.log.start()
        self.request('monitor')
        self.log.wait(offered_total=101, written_total=1, known_dropped_total=100, unconfirmed=0)

    def test_disabled_logging_and_non_events_do_not_count(self):
        for mode in ('monitor', 'block'):
            disabled = self.gate(mode + '-off', dict(mode=mode, log_enabled=False))
            self.request(mode, gate=disabled)
        self.request('block', expected=200, REQUEST_URI='/api/health')
        self.request('block', expected=200, REMOTE_ADDR='192.0.2.23')
        for change in (dict(banned=False), dict(updated=time.time() - 3900)):
            self.state.write_text(json.dumps(dict(self.record, **change)))
            self.request('block', expected=200)
        self.assertFalse(self.events.exists())
        self.log.wait(offered_total=0, known_dropped_total=0, unconfirmed=0)

    def test_missing_socket_extension_or_counter_does_not_change_decision(self):
        for mode in ('block', 'monitor'):
            self.request(mode, extra=['-d', 'disable_functions=socket_create'], strict=True)
        self.log.wait(offered_total=2, known_dropped_total=2, unconfirmed=0)
        self.log.start()
        for mode in ('block', 'monitor'):
            self.request(mode, extra=['-d', 'disable_functions=shmop_open'])
        self.log.wait(written_total=2)
        self.assertEqual(len(self.rows(self.events)), 2)
        # A failed read of the independent counter is an error, never a fake zero.
        missing = self.temp / 'missing-counter.php'
        php_config(missing, dict(self.base, log_loss_key=0))
        r = subprocess.run(self.log.php + [str(self.log.writer), 'stats', str(missing)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, b'')

    def test_sink_error_locked_file_and_recovery(self):
        self.events.mkdir()  # benign, deterministic non-regular destination
        self.log.start()
        self.request('monitor')
        self.request('block')
        self.log.wait(known_dropped_total=2, written_total=0)
        self.events.rmdir()
        self.events.touch(mode=0o640)
        with self.events.open('ab') as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            self.request('block')
            self.request('monitor')
            self.log.wait(known_dropped_total=4, written_total=0, unconfirmed=0)
            self.assertEqual(self.events.read_bytes(), b'')
        self.request('monitor')
        self.log.wait(known_dropped_total=4, written_total=1, unconfirmed=0)
        self.assertEqual(self.rows(self.events)[0]['action'], 'would_block')

    def test_concurrent_rows_format_and_rename_create_rotation(self):
        self.log.start()
        self.request('monitor', seq='first')
        self.log.wait(written_total=1)
        rotated = self.temp / 'custom-events.csv.1'
        def one(i):
            return self.request(('monitor', 'block')[i % 2], i)
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(one, i) for i in range(100)]
            # Rename + create as in the shipped rotate rule. A writer racing
            # create may already have created the replacement; never truncate it.
            os.rename(str(self.events), str(rotated))
            os.close(os.open(str(self.events), os.O_CREAT | os.O_WRONLY, 0o640))
            elapsed = [f.result() for f in futures]
        sample('active_consumer', elapsed)
        self.log.wait(offered_total=101, written_total=101, known_dropped_total=0, unconfirmed=0)
        rows = self.rows(rotated) + self.rows(self.events)
        self.assertEqual(len(rows), 101)
        expected = {'/guide/{}'.format(i): ('would_block', 'blocked')[i % 2] for i in range(100)}
        expected['/guide/first'] = 'would_block'
        self.assertEqual({row['request_uri']: row['action'] for row in rows}, expected)
        for row in rows:
            self.assertEqual(row['user_agent'], 'Reader "A", section \\B')
            self.assertEqual(row['reasons'], 'ordinary "note" | test, only')
            self.assertEqual((row['score'], row['requests']), ('42.25', '9'))
            self.assertTrue(row['timestamp'].endswith('+00:00'))

    def test_field_bounds_utf8_and_csv_quoting(self):
        self.log.start()
        self.state.write_text(json.dumps(dict(self.record, reasons=['@nota, "A"', 'b', 'c', 'd', 'e', 'omit'])))
        self.request('monitor', HTTP_HOST='=label', REQUEST_URI='/caffè/' + 'a' * 4096,
                     HTTP_USER_AGENT='a' * 510 + '€' + 'b' * 5000)
        self.request('block', HTTP_USER_AGENT='Text \\"quoted", café\r\nnext')
        self.log.wait(written_total=2, known_dropped_total=0, unconfirmed=0)
        one, two = self.rows(self.events)
        self.assertEqual(one['host'], "'=label")
        self.assertEqual(len(one['request_uri'].encode('utf-8')), 2048)
        self.assertEqual(one['user_agent'], 'a' * 510)
        self.assertEqual(one['reasons'], """'@nota, "A" | b | c | d | e""")
        self.assertEqual(two['user_agent'], 'Text \\"quoted", cafénext')
        self.assertEqual(len(self.events.read_bytes().splitlines()), 3)

    def test_destination_mismatch_incomplete_and_unprotected_file(self):
        self.log.start()
        other = self.temp / 'other.csv'
        mismatch = self.gate('changed-sink', dict(mode='block', log_file=str(other)))
        self.request('block', gate=mismatch)
        self.log.wait(known_dropped_total=1)
        self.assertFalse(other.exists())
        self.assertFalse(self.events.exists())
        self.events.touch(mode=0o640)
        self.events.write_bytes(b'old incomplete row')
        self.request('monitor')
        self.log.wait(known_dropped_total=2)
        self.assertEqual(self.events.read_bytes(), b'old incomplete row')
        self.events.write_bytes(b'')
        self.events.chmod(0o644)
        self.request('block')
        self.log.wait(known_dropped_total=3, written_total=0, unconfirmed=0)
        self.assertEqual(self.events.read_bytes(), b'')

    def test_short_write_rolls_back_no_partial_header_or_record(self):
        # Limit only this disposable writer process, not the caller or filesystem.
        def tiny_file_budget():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))
        self.log.start(preexec_fn=tiny_file_budget)
        self.request('block')
        self.log.wait(known_dropped_total=1, written_total=0, unconfirmed=0)
        self.assertEqual(self.events.read_bytes(), b'')
        self.log.stop()
        self.log.start()
        self.request('monitor')
        self.log.wait(known_dropped_total=1, written_total=1)
        self.assertEqual(len(self.rows(self.events)), 1)

    def test_accepted_is_not_committed(self):
        # A private substitute receives one ordinary offer, then exits without
        # committing it. A gap must survive the writer restart.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.bind(str(self.log.sock))
            self.request('block')
        before = self.log.wait(offered_total=1, written_total=0, known_dropped_total=0, unconfirmed=1)
        self.log.start()
        self.request('monitor')
        after = self.log.wait(offered_total=2, written_total=1, known_dropped_total=0, unconfirmed=1)
        self.assertEqual(before['epoch'], after['epoch'])

    def test_busy_private_transport_drops_without_wait(self):
        # Fixed bound; do not tune a host sysctl. Only the test owns this mailbox.
        depth = int(Path('/proc/sys/net/unix/max_dgram_qlen').read_text())
        if depth > 1024:
            self.skipTest('host datagram depth exceeds small fixture budget')
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.bind(str(self.log.sock))
            with self.assertRaises(BlockingIOError):
                for _ in range(depth + 3):
                    # A fresh sender distinguishes receiver backlog from a full
                    # per-sender SO_SNDBUF; this matches the gate's one-shot socket.
                    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as filler:
                        filler.setblocking(False)
                        filler.sendto(b'.', str(self.log.sock))
            self.request('monitor')
            self.request('block')
        self.log.wait(offered_total=2, written_total=0, known_dropped_total=2, unconfirmed=0)
        self.assertFalse(self.events.exists())


if __name__ == '__main__':
    run = unittest.main(verbosity=2, exit=False)
    if run.result.wasSuccessful():
        print('CLI_GATE_LATENCY ' + json.dumps(METRICS, sort_keys=True))
    raise SystemExit(0 if run.result.wasSuccessful() else 1)
