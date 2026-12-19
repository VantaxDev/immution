import tempfile
import unittest
from pathlib import Path
from demo_traffic import make_reader
from presentation import panel_rows

class HelpRelease(unittest.TestCase):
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


    def test_short_help_replaces_metrics_and_closes_cleanly(self):
        with tempfile.TemporaryDirectory() as root:
            r = make_reader(Path(root))
            self.addCleanup(r.close)
            for width, height in ((19, 6), (24, 8), (31, 12), (39, 8),
                                  (32, 10), (39, 11), (79, 12)):
                for view in ('traffic', 'gate'):
                    with self.subTest(width=width, height=height, view=view):
                        def render(opened):
                            return panel_rows(r, 'all', 'DEMO', width, opened,
                                              height=height, view=view)
                        normal = render(False)
                        rows = render(True)
                        visible = '\n'.join(line for line, _ in rows)
                        for label in ('HELP', 'DATI SINTETICI', 'v: vista', 'n/p: sito'):
                            self.assertIn(label, visible)
                        if height >= 8:
                            for label in ('t: periodo', 'r: refresh'):
                                self.assertIn(label, visible)
                        self.assertIn('q quit', rows[-1][0])
                        self.assertLessEqual(len(rows), height)
                        self.assertTrue(all(len(line) <= width for line, _ in rows))
                        self.assertNotEqual(normal, rows)
                        self.assertEqual(normal, render(False))
