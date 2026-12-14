"""Render contracts over synthetic fixtures; no host/service access."""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from demo_traffic import make_reader
from presentation import panel_rows

class Cockpit(unittest.TestCase):
    def test_viewports_and_disclosures(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                before = r.summary()['counts'].copy()
                for width, height in ((79,24),(119,30),(39,14),(19,6),(1,1),(79,0)):
                    for view in ('traffic','gate'):
                        for help_visible in (False,True):
                            rows = panel_rows(r,'all','DEMO',width,help_visible,height=height,view=view)
                            self.assertLessEqual(len(rows),height)
                            self.assertTrue(all(len(t)<=width and t.isascii() for t,_ in rows))
                            if width>=39 and height>=14:
                                text='\n'.join(t for t,_ in rows)
                                for label in ('DATI SINTETICI','UNKNOWN','N/D','q quit'):
                                    self.assertIn(label,text)
                rows=panel_rows(r,'all','DEMO',79,height=24)
                self.assertEqual(len(rows),24)
                self.assertTrue(all(t.startswith(('|','+')) and len(t)==79 for t,_ in rows[:-1]))
                self.assertIn('NON persone','\n'.join(t for t,_ in panel_rows(r,'all','DEMO',39,height=14)))
                self.assertEqual(before,r.summary()['counts'])
                r.warnings.append('synthetic missing source')
                self.assertIn('INCOMPLETE','\n'.join(t for t,_ in panel_rows(r,'all','DEMO',79)))
            finally:
                r.close()

    def test_compact_selected_site_is_visible(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width in (32, 33, 39):
                    for view in ('gate', 'traffic'):
                        with self.subTest(width=width, view=view):
                            rows = panel_rows(r, 'archivio.invalid', 'DEMO', width, height=14, view=view)
                            self.assertIn('Sito: archivio.invalid', '\n'.join(t for t, _ in rows))
            finally:
                r.close()

    def test_medium_height_help_commands(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                r.warnings.append('synthetic unavailable source')
                before = r.summary()['counts'].copy()
                for width in (32, 39, 79, 119):
                    for height in (13, 14):
                        for view in ('traffic', 'gate'):
                            with self.subTest(width=width, height=height, view=view):
                                rows = panel_rows(r, 'all', 'DEMO', width, True, height=height, view=view)
                                text = '\n'.join(t for t, _ in rows)
                                for label in ('HELP', 'DATI SINTETICI', 'INCOMPLETE',
                                              'n/p: sito', 't: periodo', 'r: refresh',
                                              '?: chiudi', 'q quit', 'N/D'):
                                    self.assertIn(label, text)
                                self.assertLessEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
                self.assertEqual(before, r.summary()['counts'])
            finally:
                r.close()

    def test_short_compact_help(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                r.warnings.append('synthetic missing source')
                for width in (32, 39, 79):
                    for height in (10, 11, 12):
                        for view in ('traffic', 'gate'):
                            with self.subTest(width=width, height=height, view=view):
                                rows = panel_rows(r, 'all', 'DEMO', width, True, height=height, view=view)
                                text = '\n'.join(t for t, _ in rows)
                                for label in ('DATI SINTETICI', 'INCOMPLETE', 'HELP', 'v: vista', 'q quit'):
                                    self.assertIn(label, text)
                                self.assertLessEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
            finally:
                r.close()

    def test_tiny_help_is_visible_and_bounded(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width, height in ((19, 6), (24, 8), (31, 12), (39, 8)):
                    for view in ('traffic', 'gate'):
                        with self.subTest(width=width, height=height, view=view):
                            rows = panel_rows(r, 'all', 'DEMO', width, True, height=height, view=view)
                            text = '\n'.join(t for t, _ in rows)
                            self.assertIn('DATI SINTETICI', text)
                            self.assertIn('HELP', text)
                            self.assertIn('v: vista', text)
                            self.assertIn('q quit', rows[-1][0])
                            self.assertLessEqual(len(rows), height)
                            self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
            finally:
                r.close()

    def test_tiny_view_shows_the_selected_data(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width, height in ((19, 6), (24, 8), (31, 12), (39, 8)):
                    with self.subTest(width=width, height=height):
                        traffic, gate = [
                            panel_rows(r, 'all', 'DEMO', width, height=height, view=view)
                            for view in ('traffic', 'gate')
                        ]
                        for rows in (traffic, gate):
                            self.assertLessEqual(len(rows), height)
                            self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
                            self.assertEqual(rows[0][0], 'DATI SINTETICI')
                            self.assertEqual(rows[2][0], 'UNKNOWN')
                        self.assertIn('TRAFFICO', traffic[1][0])
                        self.assertIn('Browser', traffic[3][0])
                        self.assertIn('BLOCCHI', gate[1][0])
                        self.assertEqual(gate[3][0], 'B 4 | M 4')
                        self.assertEqual(gate[4][0], 'M: solo monitor')
                        for rows in (traffic, gate):
                            self.assertTrue(rows[-1][0].startswith('q quit ? help v'))
                selected = panel_rows(r, 'archivio.invalid', 'DEMO', 24,
                                      height=8, view='gate')
                self.assertEqual(selected[3][0], 'B 0 | M 0')
                r.warnings.append('synthetic missing source')
                limited = panel_rows(r, 'all', 'DEMO', 24, height=8, view='gate')
                self.assertEqual(limited[2][0], 'UNKNOWN / INCOMPLETE')
            finally:
                r.close()

    def test_full_table_only_when_http_column_fits(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width in range(70, 80):
                    for height in (24, 27):
                        for help_visible in (False, True):
                            with self.subTest(width=width, height=height, help=help_visible):
                                rows = panel_rows(r, 'all', 'DEMO', width,
                                                  help_visible, height=height)
                                text = '\n'.join(t for t, _ in rows)
                                headers = [t for t, _ in rows if 'SITO ' in t]
                                for header in headers:
                                    self.assertIn('HTTP', header)
                                if width < 79:
                                    self.assertFalse(headers)
                                    self.assertIn('STIMA sessioni, NON persone', text)
                                for label in ('HTTP', 'UNKNOWN', 'q quit'):
                                    self.assertIn(label, text)
                                self.assertEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= width for t, _ in rows))
            finally:
                r.close()

    def test_compact_scanner_and_internal_counts(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for site in ('all', 'rivista.invalid', 'archivio.invalid'):
                    overview = r.traffic.overview(site)
                    before = overview['counts'].copy()
                    for width, height in ((39, 14), (69, 24), (79, 14)):
                        with self.subTest(site=site, width=width, height=height):
                            rows = panel_rows(r, site, 'DEMO', width, height=height)
                            text = '\n'.join(t for t, _ in rows)
                            counts = overview['counts']
                            scanner, internal = ((counts['scanner'], counts['internal'])
                                                 if overview['requests'] else ('N/D', 'N/D'))
                            self.assertIn('Scanner %s | Interne %s' % (scanner, internal), text)
                            self.assertIn('Selftest esclusi', text)
                            self.assertIn('MB RISPARMIATI: N/D', text)
                            self.assertIn('UNKNOWN', text)
                            self.assertEqual(len(rows), height)
                            self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
                    self.assertEqual(before, r.traffic.overview(site)['counts'])
            finally:
                r.close()

    def test_compact_view_has_distinct_decks(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width, height in ((39, 14), (39, 16), (69, 24), (79, 14)):
                    for site in ('all', 'rivista.invalid', 'archivio.invalid'):
                        with self.subTest(width=width, height=height, site=site):
                            summary = r.summary(site)
                            before = summary['counts'].copy()
                            def render(view):
                                rows = panel_rows(r, site, 'DEMO', width, height=height, view=view)
                                self.assertEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
                                return '\n'.join(t for t, _ in rows)

                            traffic, gate = render('traffic'), render('gate')
                            self.assertIn('COCKPIT / TRAFFICO', traffic)
                            self.assertIn('COCKPIT / BLOCCHI', gate)
                            self.assertIn('Scanner', traffic)
                            self.assertNotIn('Scanner', gate)
                            self.assertIn('Host dichiarati, non verificati', gate)
                            if site == 'archivio.invalid':
                                self.assertIn('Nessun blocco osservato', gate)
                            else:
                                self.assertIn('rivista.invalid B 4 M 4', gate)
                            self.assertIn('B %s | M %s consentite' %
                                          (before['blocked'], before['would_block']), gate)
                            for screen in (traffic, gate):
                                for label in ('DATI SINTETICI', 'UNKNOWN', 'N/D',
                                              'Selftest esclusi', 'MB RISPARMIATI: N/D', 'q quit'):
                                    self.assertIn(label, screen)
                            self.assertEqual(before, r.summary(site)['counts'])
            finally:
                r.close()

    def test_compact_health_when_row_available(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                before = r.traffic.overview()
                for width, height in ((39, 15), (69, 24), (79, 15)):
                    for help_visible in (False, True):
                        with self.subTest(width=width, height=height, help=help_visible):
                            rows = panel_rows(r, 'all', 'FAIL: inactive', width,
                                              help_visible, height=height)
                            text = '\n'.join(t for t, _ in rows)
                            self.assertIn('Stato: FAIL: inactive', text)
                            self.assertIn('UNKNOWN', text)
                            self.assertIn('q quit', text)
                            self.assertEqual(len(rows), height)
                            self.assertTrue(all(len(t) <= width for t, _ in rows))
                            if not help_visible:
                                self.assertIn('Scanner', text)
                                self.assertIn('Selftest esclusi', text)
                self.assertEqual(before, r.traffic.overview())
            finally:
                r.close()

    def test_compact_both_service_details(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                before = r.traffic.overview()
                for state in ('active/running', 'failed/failed', 'inactive/dead', 'unknown'):
                    status = 'immution=active/running apache2=' + state
                    for width, height in ((39, 16), (39, 17), (69, 24), (79, 16)):
                        for help_visible in (False, True):
                            with self.subTest(state=state, width=width, height=height, help=help_visible):
                                rows = panel_rows(r, 'all', status, width, help_visible, height=height)
                                text = '\n'.join(t for t, _ in rows)
                                self.assertIn('immution=active/running', text)
                                self.assertIn('apache2=' + state, text)
                                self.assertIn('UNKNOWN', text)
                                self.assertIn('q quit', text)
                                self.assertEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= width and t.isascii() for t, _ in rows))
                                if not help_visible:
                                    for label in ('Scanner', 'Selftest esclusi', 'MB RISPARMIATI: N/D'):
                                        self.assertIn(label, text)
                self.assertEqual(before, r.traffic.overview())
            finally:
                r.close()

    def test_full_layout_keeps_second_service_failure_visible(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for state in ('failed/failed', 'inactive/dead', 'unknown'):
                    status = 'immution=activating/auto-restart apache2=' + state
                    for height in (24, 27, 30):
                        for help_visible in (False, True):
                            with self.subTest(state=state, height=height, help=help_visible):
                                rows = panel_rows(r, 'all', status, 79, help_visible,
                                                  height=height)
                                text = '\n'.join(t for t, _ in rows)
                                self.assertIn(status, text)
                                self.assertIn('COPERTURA UNKNOWN', text)
                                self.assertIn('q quit', text)
                                self.assertEqual(len(rows), height)
                                self.assertTrue(all(len(t) <= 79 for t, _ in rows))
            finally:
                r.close()

    def test_configured_savings_survive_every_layout(self):
        from presentation import savings_rows
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                for width, height in ((79, 24), (119, 30), (39, 14), (24, 8)):
                    for baseline, block in ((50000, 2000), (0, 2000), (2000, 2000)):
                        with self.subTest(width=width, height=height, baseline=baseline):
                            expected = savings_rows(4, 0, baseline, block)[0].split(': ')[-1]
                            rows = panel_rows(r, 'all', 'DEMO', width, baseline=baseline,
                                              block_bytes=block, height=height)
                            text = '\n'.join(t for t, _ in rows)
                            self.assertIn('MB STIMA: ' + expected, text)
                            self.assertNotIn('MB RISPARMIATI: N/D', text)
                for height in (24, 30):
                    rows = panel_rows(r, 'all', 'DEMO', 79, baseline=50000,
                                      block_bytes=2000, height=height)
                    glyphs = savings_rows(4, 75, 50000, 2000)[1:4]
                    found = [any(g.strip() in t for t, style in rows if style == 'metric') for g in glyphs]
                    self.assertEqual(found, [height >= 27] * 3)
            finally:
                r.close()


    def test_wide_site_labels_use_available_columns(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                overview = r.traffic.overview()
                entry = next(iter(overview['sites'].values()))
                names = ['same-long-mapped-site-prefix-' + suffix + '.invalid'
                         for suffix in ('first', 'second')]
                overview['sites'] = {name: entry for name in names}
                with patch.object(r.traffic, 'overview', return_value=overview):
                    for width in (99, 119, 159):
                        with self.subTest(width=width):
                            rows = panel_rows(r, 'all', 'DEMO', width, height=24)
                            text = '\n'.join(t for t, _ in rows)
                            for name in names:
                                self.assertIn(name, text)
                            self.assertIn('BROWSER', text)
                            self.assertIn('HTTP', text)
                            self.assertEqual(len(rows), 24)
                            self.assertTrue(all(len(t) <= width for t, _ in rows))
                    rows = panel_rows(r, 'all', 'DEMO', 79, height=24)
                    self.assertTrue(any(names[0][:27] + '~' in t for t, _ in rows))
            finally:
                r.close()

if __name__=='__main__': unittest.main()

class TinyScope(unittest.TestCase):
    def test_selected_site_and_range_use_spare_tiny_rows(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            try:
                before = r.summary()['counts'].copy()
                for view in ('traffic', 'gate'):
                    for site in ('all', 'example.test'):
                        for width, height in ((24, 8), (31, 9), (39, 9)):
                            rows = panel_rows(r, site, 'DEMO', width, height=height, view=view)
                            text = '\n'.join(t for t, _ in rows)
                            self.assertIn('Sito: ' + site, text)
                            self.assertIn('UNKNOWN', text)
                            self.assertIn('q quit', rows[-1][0])
                            self.assertLessEqual(len(rows), height)
                            self.assertTrue(all(len(t) <= width for t, _ in rows))
                            if width >= 30 and height >= 9:
                                self.assertIn('%s..%s)' % (r.window.start.date(), r.window.end.date()), text)
                self.assertEqual(before, r.summary()['counts'])
            finally:
                r.close()
