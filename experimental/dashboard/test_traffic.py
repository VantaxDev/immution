"""Synthetic, deterministic traffic evidence; never production access logs."""
from datetime import datetime, timezone, timedelta
import gzip
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import live
import traffic
from timeframes import resolve_window

NOW = datetime.fromisoformat('2026-11-06T12:00:00+00:00')
UA = 'Mozilla/5.0 (Synthetic Private-UA) AppleWebKit/537.36 Chrome/130.0 Safari/537.36'
UA2 = 'Mozilla/5.0 (Synthetic Second-UA) Firefox/130.0'
SITE = 'example.invalid'


def row(stamp='2026-11-06T10:00:00+00:00', ip='192.0.2.1', ua=UA, path='/', status=200, ref='-', method='GET'):
    stamp = datetime.fromisoformat(stamp)
    months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
    date = '%02d/%s/%04d:%s %s' % (stamp.day, months[stamp.month-1], stamp.year, stamp.strftime('%H:%M:%S'), stamp.strftime('%z'))
    return '%s - - [%s] "%s %s HTTP/1.1" %s 100 "%s" "%s"\n' % (ip, date, method, path, status, ref, ua)


def visit(ip='192.0.2.1', ua=UA, stamp='2026-11-06T10:00:00+00:00'):
    later = (datetime.fromisoformat(stamp) + timedelta(seconds=54)).isoformat()
    return row(stamp, ip, ua) + row(later, ip, ua, '/about?private=secret', ref='https://' + SITE + '/')


class TrafficTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'private-vhost.log'
        self.reader = traffic.Traffic([(SITE, self.path)])

    def refresh(self, content=None, now=NOW, timeframe='today'):
        if content is not None:
            self.path.write_text(content)
        self.reader.refresh(resolve_window(timeframe, now), now)
        return self.reader.summary()

    def totals(self):
        result = {k: 0 for k in traffic.CATEGORIES}
        for counter in self.reader.summary()['counts'].values():
            for key, value in counter.items():
                result[key] += value
        return result

    def test_apache_compact_offsets_across_supported_python_versions(self):
        for offset, utc in [('+0100', '2026-12-10T11:34:56+00:00'),
                            ('-0330', '2026-12-10T16:04:56+00:00'),
                            ('+0545', '2026-12-10T06:49:56+00:00')]:
            with self.subTest(offset=offset):
                self.assertEqual(traffic.timestamp('10/Dec/2026:12:34:56 ' + offset).isoformat(), utc)

    def test_raw_target_controls_do_not_create_browser_evidence(self):
        # urlsplit silently removes leading C0 controls; reject before parsing.
        for path in ('\x00/about', '\x01/about', '/ab\x01out', '/about\x7f'):
            with self.subTest(path=repr(path)):
                self.reader.signature = None
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path=path, ref='https://' + SITE + '/'))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Percent-encoded controls are not literal malformed log characters.
        self.refresh(visit().replace('/about?', '/about%01?'))
        self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 0)
        self.assertEqual(self.totals()['browser_like'], 1)

    def test_literal_referrer_controls_do_not_create_browser_evidence(self):
        for ref in ('\x00https://' + SITE + '/',
                    'https://exa\tmple.invalid/',
                    'https://' + SITE + '/\x7f'):
            with self.subTest(ref=repr(ref)):
                self.reader.signature = None
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path='/about', ref=ref))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Encoded characters are legal URL data, not literal log controls.
        self.refresh(visit().replace('https://' + SITE + '/', 'https://' + SITE + '/%01'))
        self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 0)
        self.assertEqual(self.totals()['browser_like'], 1)

    def test_invalid_referrer_ports_do_not_create_browser_evidence(self):
        for port in ('abc', '-1', '65536', '443extra'):
            with self.subTest(invalid=port):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path='/about', ref='https://' + SITE + ':' + port + '/'))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Valid explicit ports do not change the operator's hostname mapping.
        for port in ('0', '443', '8443', '65535'):
            with self.subTest(valid=port):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path='/about', ref='https://' + SITE + ':' + port + '/'))
                self.assertFalse(self.reader.issues)
                self.assertEqual(self.totals()['browser_like'], 1)

    def test_literal_spaces_in_referrers_do_not_create_browser_evidence(self):
        for ref in (' https://' + SITE + '/', 'https://' + SITE + '/with spaces',
                    'https://' + SITE + '/?q=a b', 'https://' + SITE + '/ '):
            with self.subTest(ref=repr(ref)):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path='/about', ref=ref))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Encoded spaces and the missing-referrer placeholder are unaffected.
        self.reader = traffic.Traffic([(SITE, self.path)])
        self.refresh(visit().replace('https://' + SITE + '/', 'https://' + SITE + '/with%20spaces'))
        self.assertFalse(self.reader.issues)
        self.assertEqual(self.totals()['browser_like'], 1)

    def test_malformed_percent_escapes_do_not_create_browser_evidence(self):
        for path in ('/about%', '/about%2', '/about%GG', '/about?q=%XZ'):
            with self.subTest(path=path):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path=path, ref='https://' + SITE + '/'))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        for path in ('/about%25', '/caf%C3%A9', '/about?q=%2f', '/about%252G'):
            with self.subTest(valid=path):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path=path, ref='https://' + SITE + '/'))
                self.assertFalse(self.reader.issues)
                self.assertEqual(self.totals()['browser_like'], 1)

    def test_request_fragments_are_not_page_evidence(self):
        for path in ('/about#section', '/about#', '/about?q=x#section'):
            with self.subTest(path=path):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path=path, ref='https://' + SITE + '/'))
                self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 1)
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
                self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Encoded hashes are path/query data; fragments in referrers are legal.
        for path in ('/about%23section', '/about?q=%23section'):
            self.reader = traffic.Traffic([(SITE, self.path)])
            self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                     path=path, ref='https://' + SITE + '/#section'))
            self.assertFalse(self.reader.issues)
            self.assertEqual(self.totals()['browser_like'], 1)

    def test_technical_endpoint_boundaries_preserve_real_pages(self):
        for path, expected in (('/healthcare', 1), ('/metrics-guide', 1),
                               ('/apiary', 1), ('/api', 0), ('/api/data', 0),
                               ('/health', 0), ('/health/ready', 0),
                               ('/metrics', 0), ('/metrics/detail', 0)):
            with self.subTest(path=path):
                self.reader = traffic.Traffic([(SITE, self.path)])
                self.refresh(row() + row(stamp='2026-11-06T10:00:54+00:00',
                                         path=path, ref='https://' + SITE + '/'))
                self.assertEqual(self.totals()['browser_like'], expected)
                self.assertEqual(self.totals()['ambiguous'], 1 - expected)
                self.assertEqual(sum(self.reader.summary()['records'].values()), 2)
                self.assertEqual(sum(self.totals().values()), 1)
                self.assertFalse(self.reader.issues)
                self.assertIn('coverage UNKNOWN', '\n'.join(self.reader.report()))

    def test_explicit_opt_in_default_unavailable_not_gate_subtraction(self):
        r = live.Reader([])
        self.addCleanup(r.close)
        r.refresh(NOW)
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(r.traffic.report()))
        self.assertIn('gate events cannot count visits', '\n'.join(r.traffic.report()))

    def test_two_navigations_with_delay_and_referrer_browser_compatible_not_humans(self):
        self.refresh(visit())
        self.assertEqual(self.totals()['browser_like'], 1)
        report = '\n'.join(self.reader.report())
        self.assertIn('non umani verificati', report)
        self.assertIn('not continuous history', report)
        self.assertIn('STIMA BROWSER 1 observed', report)

    def test_653_single_home_successes_remain_ambiguous(self):
        self.refresh(''.join(row(ip='192.0.%d.%d' % (i // 254, i % 254 + 1)) for i in range(653)))
        self.assertEqual(self.totals()['browser_like'], 0)
        self.assertEqual(self.totals()['ambiguous'], 653)

    def test_same_ip_different_ua_groups_not_distinct_person_claim(self):
        self.refresh(visit() + visit(ua=UA2))
        self.assertEqual(self.totals()['browser_like'], 2)
        self.assertIn('NAT may merge visitors', '\n'.join(self.reader.report()))
        self.refresh(visit() + visit(stamp='2026-11-06T10:01:00+00:00'))
        self.assertEqual(self.totals()['browser_like'], 1)  # same IP/UA may merge actual people

    def test_different_ip_repeat_cannot_be_deduplicated_to_person(self):
        self.refresh(visit() + visit(ip='198.51.100.1'))
        self.assertEqual(self.totals()['browser_like'], 2)
        self.assertIn('IP/UA changes may split one visitor', '\n'.join(self.reader.report()))

    def test_browser_spoof_scanner_contaminates_source_day_even_other_ua(self):
        self.refresh(visit() + row(path='/.env?private=secret', ua=UA2))
        self.assertEqual(self.totals()['browser_like'], 0)
        self.assertEqual(self.totals()['scanner'], 1)
        self.assertEqual(self.totals()['ambiguous'], 1)

    def test_declared_tool_and_headless_and_internal_are_separate(self):
        self.refresh(visit(ua=UA + ' HeadlessChrome/130.0') +
                     visit(ip='192.0.2.2', ua='Googlebot/2.1') +
                     visit(ip='127.0.0.1') +
                     visit(ip='192.0.2.3', ua='IMMUTION-readonly-SEO-audit'))
        self.assertEqual(self.totals(), dict(browser_like=0, ambiguous=0, declared_bot=2, scanner=0, internal=2))

    def test_bot_ua_elsewhere_downgrades_browser_source_not_promoted_by_subtraction(self):
        self.refresh(visit() + row(ua='curl/8.0'))
        self.assertEqual(self.totals()['browser_like'], 0)
        self.assertEqual(self.totals()['ambiguous'], 1)
        self.assertEqual(self.totals()['declared_bot'], 1)

    def test_mapped_ipv4_bot_evidence_contaminates_native_address(self):
        for browser_ip, bot_ip in (('192.0.2.1', '::ffff:192.0.2.1'),
                                   ('::ffff:c000:201', '192.0.2.1')):
            with self.subTest(browser_ip=browser_ip):
                self.refresh(visit(ip=browser_ip) + row(ip=bot_ip, ua='curl/8.0'))
                self.assertEqual(self.totals()['browser_like'], 0)
                self.assertEqual(self.totals()['ambiguous'], 1)
                self.assertEqual(self.totals()['declared_bot'], 1)

    def test_mapped_ipv4_loopback_is_internal_not_browser(self):
        self.refresh(visit(ip='::ffff:127.0.0.1'))
        self.assertEqual(self.totals()['internal'], 1)
        self.assertEqual(self.totals()['browser_like'], 0)

    def test_mapped_ipv4_same_address_merges_but_native_ipv6_stays_distinct(self):
        self.refresh(visit() + visit(ip='::ffff:c000:201'))
        self.assertEqual(self.totals()['browser_like'], 1)
        self.refresh(visit() + visit(ip='2001:db8::c000:201'))
        self.assertEqual(self.totals()['browser_like'], 2)

    def test_redirect_assets_favicon_referrer_alone_no_extra_people(self):
        content = row(status=301) + row() + row('2026-11-06T10:00:54+00:00', path='/favicon.ico', ref='https://example.invalid/')
        content += row('2026-11-06T10:00:55+00:00', path='/style.css', ref='https://example.invalid/')
        self.refresh(content)
        self.assertEqual(self.totals()['browser_like'], 0)
        self.assertEqual(self.totals()['ambiguous'], 1)
        self.refresh(visit() + content)
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertEqual(sum(self.totals().values()), 1)

    def test_fast_reloads_and_forged_external_referrer_remain_ambiguous(self):
        self.refresh(row() + row('2026-11-06T10:00:02+00:00', ref='https://example.invalid/'))
        self.assertEqual(self.totals()['browser_like'], 0)
        self.refresh(row() + row('2026-11-06T10:00:54+00:00', ref='https://example.invalid.evil.invalid/'))
        self.assertEqual(self.totals()['browser_like'], 0)

    def test_exact_inactivity_boundary_30min_vs_over_30min(self):
        self.refresh(row() + row('2026-11-06T10:30:00+00:00', ref='https://example.invalid/'))
        self.assertEqual(self.totals()['browser_like'], 1)
        self.refresh(row() + row('2026-11-06T10:30:01+00:00', ref='https://example.invalid/'))
        self.assertEqual(self.totals()['browser_like'], 0)
        self.assertEqual(self.totals()['ambiguous'], 2)

    def test_midnight_half_open_and_future_cutoff(self):
        self.refresh(visit(stamp='2026-11-05T22:59:59+00:00') + visit() + visit(stamp=NOW.isoformat()))
        self.assertEqual(self.totals()['browser_like'], 1)
        # second request straddled midnight becomes ambiguous current-day group.
        self.assertEqual(self.totals()['ambiguous'], 1)
        self.assertEqual(sum(self.reader.summary()['records'].values()), 3)

    def test_dst_fallback_25h_repeated_hour_distinct_instants(self):
        now = datetime.fromisoformat('2026-10-26T00:00:00+00:00')
        self.refresh(visit(stamp='2026-10-25T02:10:00+02:00') + visit(stamp='2026-10-25T02:10:00+01:00'), now, 'yesterday')
        start, end = self.reader.window.key
        self.assertEqual((end-start).total_seconds(), 25*3600)
        self.assertEqual(self.totals()['browser_like'], 2)
        self.assertEqual(len(self.reader.summary()['records']), 1)

    def test_dst_spring_forward_23h_and_offset_midnight(self):
        now = datetime.fromisoformat('2026-03-30T00:00:00+00:00')
        self.refresh(visit(stamp='2026-03-29T00:00:00+01:00') + row('2026-03-30T00:00:00+02:00'), now, 'yesterday')
        start, end = self.reader.window.key
        self.assertEqual((end-start).total_seconds(), 23*3600)
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertEqual(sum(self.reader.summary()['records'].values()), 2)

    def test_invalid_offset_minutes_are_not_normalized_into_observations(self):
        valid = visit()
        invalid = ''.join(visit().replace(' +0000]', ' ' + offset + ']')
                          for offset in ('+0060', '-0060', '+1261', '+2400'))
        self.refresh(valid + invalid)
        self.assertEqual(sum(self.reader.summary()['records'].values()), 2)
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertEqual(self.reader.issues[(SITE, 'unparseable')], 8)
        self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        # Non-hour offsets remain valid and denote the correct UTC instant.
        self.assertEqual(traffic.timestamp('06/Nov/2026:10:00:00 +0545'),
                         datetime.fromisoformat('2026-11-06T04:15:00+00:00'))
        self.assertEqual(traffic.timestamp('06/Nov/2026:10:00:00 -0330'),
                         datetime.fromisoformat('2026-11-06T13:30:00+00:00'))

    def test_source_spec_validates_each_dns_label(self):
        for site in ('example..invalid', 'example.-bad.invalid',
                     'example.bad-.invalid', 'a' * 64 + '.invalid'):
            with self.subTest(site=site), self.assertRaises(ValueError):
                traffic.source_spec(site + '=/synthetic/unused')
        for site in ('EXAMPLE.INVALID', 'a' * 63 + '.invalid',
                     'my-site.example.invalid', 'localhost'):
            with self.subTest(site=site):
                self.assertEqual(traffic.source_spec(site + '=/synthetic/unused')[0],
                                 site.lower())

    def test_transient_read_failure_retries_after_cooldown_without_metadata_change(self):
        self.path.write_text(visit())
        before = self.path.stat()
        with patch.object(traffic, 'monotonic', return_value=100, create=True), \
                patch.object(traffic, 'regular_open', side_effect=PermissionError('private-sentinel')):
            self.refresh()
        self.assertEqual(self.reader.issues[(SITE, 'read_error')], 1)
        self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(self.reader.report()))
        with patch.object(traffic, 'monotonic', return_value=110, create=True), \
                patch.object(traffic, 'regular_open') as opener:
            self.refresh()
            opener.assert_not_called()  # no retry storm on rapid refreshes
        with patch.object(traffic, 'monotonic', return_value=131, create=True):
            self.refresh()
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertEqual(self.reader.overview()['requests'], 2)
        self.assertNotIn((SITE, 'read_error'), self.reader.issues)
        self.assertNotIn('INCOMPLETE', '\n'.join(self.reader.report()))
        after = self.path.stat()
        self.assertEqual((before.st_size, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        with patch.object(traffic, 'monotonic', return_value=200, create=True), \
                patch.object(traffic, 'regular_open') as opener:
            self.refresh()
            opener.assert_not_called()  # recovered success remains cached
        self.assertNotIn('private-sentinel', '\n'.join(self.reader.report()))

    def test_permission_change_invalidates_cached_source_observations(self):
        self.refresh(visit())
        self.assertEqual(self.totals()['browser_like'], 1)
        original_mode = self.path.stat().st_mode & 0o777
        self.path.chmod(0)
        # Permission failure is injected so this also exercises root-run CI.
        with patch.object(traffic, 'regular_open', side_effect=PermissionError('synthetic')):
            self.refresh()
        self.assertEqual(self.reader.overview()['requests'], 0)
        self.assertEqual(self.reader.issues[(SITE, 'read_error')], 1)
        report = '\n'.join(self.reader.report())
        self.assertIn('INCOMPLETE', report)
        self.assertIn('STIMA BROWSER: N/D', report)
        self.assertNotIn(str(self.path), report)
        self.path.chmod(original_mode)
        self.refresh()
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertNotIn((SITE, 'read_error'), self.reader.issues)

    def test_card_empty_source_health_is_visible_without_private_paths(self):
        self.refresh()
        card = '\n'.join(self.reader.card())
        self.assertIn('N/D', card)
        self.assertIn('UNKNOWN/INCOMPLETE', card)
        self.assertNotIn(str(self.path), card)
        self.refresh('')
        card = '\n'.join(self.reader.card())
        self.assertIn('UNKNOWN', card)
        self.assertNotIn('INCOMPLETE', card)
        self.assertIn('N/D', card)
        self.refresh('private invalid record\n')
        card = '\n'.join(self.reader.card())
        self.assertIn('UNKNOWN/INCOMPLETE', card)
        self.assertNotIn('private invalid record', card)

    def test_card_multisite_surfaces_partial_source_health(self):
        self.reader = traffic.Traffic([(SITE, self.path),
                                       ('other.invalid', self.path.parent / 'absent.log')])
        self.refresh(visit())
        card = '\n'.join(self.reader.card())
        self.assertIn('2 siti', card)
        self.assertIn('UNKNOWN/INCOMPLETE', card)
        self.assertIn('--once', card)
        self.assertNotIn(str(self.path.parent), card)
        self.assertNotIn('INCOMPLETE', '\n'.join(self.reader.card(SITE)))
        self.assertIn('INCOMPLETE', '\n'.join(self.reader.card('other.invalid')))

    def test_missing_empty_and_invalid_not_false_zero(self):
        self.refresh()
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(self.reader.report()))
        self.refresh('')
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(self.reader.report()))
        self.refresh('secret token invalid data\n')
        self.assertIn('unparseable=1', '\n'.join(self.reader.report()))
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(self.reader.report()))

    def test_partial_truncated_and_malformed_visible_with_observed_counts(self):
        self.refresh(visit() + '192.0.2.99 partial private sentinel')
        self.assertEqual(self.totals()['browser_like'], 1)
        self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        self.refresh('bad line\n')
        report = '\n'.join(self.reader.report())
        self.assertIn('source_shrank=1', report)
        self.assertIn('STIMA BROWSER: N/D', report)

    def test_rotation_budget_prefers_recent_numeric_order(self):
        self.path.write_text('')
        recent = row(ip='192.0.2.2')
        Path(str(self.path)+'.2').write_text(recent)
        Path(str(self.path)+'.10').write_text(row(ip='192.0.2.10', ua='curl/8'))
        with patch.object(traffic, 'BUDGET', len(recent.encode())):
            self.refresh()
        self.assertEqual(self.totals()['ambiguous'], 1)
        self.assertEqual(self.totals()['declared_bot'], 0)
        self.assertIn('read_budget', '\n'.join(self.reader.report()))

    def test_file_cap_selects_recent_rotations_not_directory_iteration_order(self):
        self.path.write_text('')
        for number in reversed(range(1, 41)):
            Path(str(self.path)+'.'+str(number)).write_text('')
        files, _, issues = self.reader.discover()
        self.assertEqual([p.name for _, p in files],
                         [self.path.name] + [self.path.name+'.'+str(n) for n in range(1, 32)])
        self.assertTrue(issues[(SITE, 'file_limit')])

    def test_rotations_gzip_corruption_duplicate_and_unreadable(self):
        self.path.write_text(visit())
        with gzip.open(str(self.path)+'.1.gz', 'wb') as handle:
            handle.write(visit(ip='192.0.2.2').encode())
        self.refresh()
        self.assertEqual(self.totals()['browser_like'], 2)
        Path(str(self.path)+'.2.gz').write_bytes(b'\x1f\x8bgarbage')
        self.refresh()
        self.assertIn('read_error', '\n'.join(self.reader.report()))
        # During compression overlap, prefer uncompressed .1 over .1.gz.
        Path(str(self.path)+'.1').write_text(visit(ip='192.0.2.2'))
        self.refresh()
        self.assertEqual(self.totals()['browser_like'], 2)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX')
    def test_nonregular_fifo_never_opened_and_other_source_survives(self):
        os.mkfifo(self.path)
        self.refresh()
        self.assertIn('nonregular', '\n'.join(self.reader.report()))
        with self.assertRaises(OSError):
            traffic.regular_open(self.path)

    def test_budget_and_event_limits_explicit_not_complete(self):
        with patch.object(traffic, 'BUDGET', 100):
            self.refresh(visit())
        self.assertIn('INCOMPLETE', '\n'.join(self.reader.report()))
        self.reader.signature = None
        with patch.object(traffic, 'MAX_EVENTS', 1):
            self.refresh()
        self.assertEqual(sum(self.reader.summary()['records'].values()), 1)
        self.assertIn('event_limit=1', '\n'.join(self.reader.report()))

    def test_cache_no_reread_and_cutoff_moves_without_stale_summary(self):
        future = visit(stamp='2026-11-06T12:00:01+00:00')
        self.refresh(visit() + future)
        self.assertEqual(self.totals()['browser_like'], 1)
        before = self.reader.bytes_read
        self.refresh(now=NOW+timedelta(minutes=2))
        self.assertEqual(self.reader.bytes_read, before)
        self.assertEqual(self.totals()['browser_like'], 2)
        self.path.write_text(visit(ip='192.0.2.2'))
        self.refresh()
        self.assertGreater(self.reader.bytes_read, before)
        self.assertEqual(self.totals()['browser_like'], 1)

    def test_counts_only_no_raw_identity_path_ua_or_private_source_exports(self):
        self.refresh(visit())
        output = '\n'.join(self.reader.report()) + repr(self.reader.events)
        for secret in ('192.0.2.1', 'Private-UA', '/about', 'private=secret', str(self.path), 'Chrome/130'):
            self.assertNotIn(secret, output)
        self.assertIn('Snapshot:', output)
        self.assertIn('UNKNOWN', output)

    def test_mapping_validation_and_distinct_sites(self):
        for value in ('http://secret.invalid=x', '192.0.2.1=x', '2130706433=x', '0x7f000001=x', 'all=x', 'unknown=x', 'evil\x1b.invalid=x', 'example.invalid'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                traffic.source_spec(value)
        self.assertEqual(traffic.source_spec('example.invalid=/tmp/fake')[0], SITE)
        with self.assertRaises(ValueError):
            traffic.Traffic([(SITE, self.path), (SITE, self.path)])


    def test_per_site_daily_counts_and_cross_source_bot_contamination(self):
        other = self.path.with_name('other.log')
        other.write_text(row(ip='192.0.2.1', ua='curl/8.0'))
        self.path.write_text(visit() + visit(ip='192.0.2.2'))
        self.reader = traffic.Traffic([(SITE, self.path), ('other.invalid', other)])
        self.refresh()
        report = '\n'.join(self.reader.report(SITE))
        self.assertIn('STIMA BROWSER 1 observed | ambiguous 1', report)
        self.assertNotIn('other.invalid |', report)
        self.assertIn('2 siti', self.reader.card()[0])

    def test_cli_export_counts_only_and_existing_no_clobber_retained(self):
        from contextlib import redirect_stderr
        import io
        self.path.write_text(visit())
        events = self.path.with_name('events.csv')
        events.write_text(','.join(live.HEADER)+'\n')
        output = self.path.with_name('aggregate.txt')
        arguments = ['--log', str(events), '--access-log', SITE+'='+str(self.path),
                     '--start', '2026-11-06', '--end', '2026-11-07', '--export', str(output)]
        with patch.object(live, 'health', return_value='synthetic'), patch.object(live, 'datetime') as clock:
            clock.now.return_value = NOW
            self.assertEqual(live.main(arguments), 0)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        text = output.read_text()
        self.assertIn('STIMA BROWSER 1 observed', text)
        for secret in ('192.0.2.1', 'Private-UA', str(self.path), 'private=secret'):
            self.assertNotIn(secret, text)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            live.main(arguments)
        self.assertEqual(output.read_text(), text)

    def test_live_integration_selected_site_card_dump_and_viewport(self):
        self.path.write_text(visit())
        r = live.Reader([], access_logs=[(SITE, self.path)])
        self.addCleanup(r.close)
        r.refresh(NOW)
        text = live.dump_text(r, SITE)
        self.assertIn('STIMA BROWSER 1 observed', text)
        self.assertIn('2026-11-06T00:00:00+01:00', text)
        self.assertIn('STIMA BROWSER: N/D', '\n'.join(r.traffic.report('other.invalid')))
        for height, width in ((24,79), (18,59), (10,40), (1,1)):
            panel = live.panel_rows(r, SITE, 'synthetic', width, height=height)
            self.assertLessEqual(len(panel), height)
            self.assertTrue(all(len(line) <= width for line, _ in panel))
        panel = live.panel_rows(r, SITE, 'synthetic', 79, height=24)
        self.assertIn('BROWSER 1 STIMA', '\n'.join(line for line, _ in panel))
