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

