"""Fixed terminal columns must survive color, language and line wrapping."""

import contextlib
import io
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m
from src.terminal import cell_width, logo_lines


ANSI = re.compile(r"\x1b\[[0-9;]*m")
KEY = re.compile(r"\[([0-9A-Z])\]  ")


class MenuLayout(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock(m, "root", self.root)
        self.mock(m, "guard", self.root / "security")
        self.mock(m, "relay", self.root / "relay")
        self.mock(m, "language", "zh")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "ask", return_value="0")
        self.mock(m.projects, "active", return_value=[])
        self.mock(m.projects, "standalone", return_value=False)
        self.mock(m, "sub", side_effect=AssertionError("unexpected command"))
        stack.enter_context(patch.dict(os.environ, {"TERM": "xterm-256color", "COLORTERM": "truecolor",
                                                   "COLORFGBG": "15;0"}))
        os.environ.pop("NO_COLOR", None)
        self.tty = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.tty.isatty = lambda: True

    def output(self, cols, lines, fun):
        self.tty.seek(0)
        self.tty.truncate()
        with patch.object(m.shutil, "get_terminal_size", return_value=os.terminal_size((cols, lines))):
            fun()
        return self.tty.getvalue()

    def test_logo_uses_available_space_and_resets_color_per_row(self):
        for cols, rows, height in ((79, 6, 6), (60, 5, 5), (36, 5, 1), (79, 3, 1), (16, 0, 0)):
            lines = logo_lines(cols, rows, m.logo_colors())
            self.assertEqual(len(lines), height)
            self.assertEqual([ANSI.sub("", x) for x in lines], logo_lines(cols, rows, ()))
            for line in lines:
                self.assertLessEqual(cell_width(ANSI.sub("", line)), cols)
                self.assertTrue(line.endswith("\x1b[0m"))
        self.assertIn("38;2;", self.output(80, 24, m.logo))
        with patch.dict(os.environ, COLORTERM=""):
            self.assertIn("38;5;", self.output(80, 24, m.logo))
            with patch.dict(os.environ, TERM="xterm"):
                self.assertIn("\x1b[1;35m", self.output(80, 24, m.logo))
        with patch.dict(os.environ, COLORFGBG="0;15"):
            self.assertIn("38;5;28m", self.output(80, 24, m.logo))

    def test_no_ansi_or_automatic_wordmark_in_pipes_and_dumb_terminals(self):
        with patch.dict(os.environ, NO_COLOR="1"):
            self.assertNotIn("\x1b", self.output(80, 24, m.menu))
        with patch.dict(os.environ, TERM="dumb"):
            self.assertNotIn("\x1b", self.output(80, 24, m.menu))
            self.assertNotIn("____", self.tty.getvalue())
        self.tty.isatty = lambda: False
        self.assertNotIn("\x1b", self.output(80, 24, m.menu))
        self.assertNotIn("____", self.tty.getvalue())

    def test_indented_continuations_and_multidigit_keys(self):
        left = m.option_cell("2", "🇸🇬 节点 sehr lange Bezeichnung", 23, 2)
        right = m.option_cell("10", "数据 e\u0301 较长的说明文字换行", 23, 2)
        rows = [ANSI.sub("", s) for s in m.option_row([left, right], 23)]
        self.assertGreater(len(rows), 1)
        self.assertTrue(rows[0].startswith("  [ 2]  "))
        self.assertEqual(cell_width(rows[0].split("[10]")[0]), 25)
        self.assertTrue(rows[1].startswith(" " * 8))
        for i, row in enumerate(rows):
            self.assertLessEqual(cell_width(row), 46)
            if i and i < len(right):
                tail = ANSI.sub("", right[i][0]).lstrip()
                self.assertEqual(cell_width(row.removesuffix(tail)), 31)

    def test_main_menu_keys_align_without_icons_in_all_languages(self):
        (self.root / "domain").write_text("demo.example.org")
        (self.root / "caddy.json").touch()
        (self.root / "subscriptions").mkdir()
        (self.root / "subscriptions" / ("sub-" + "c" * 64)).touch()
        self.mock(m, "clients", return_value=[dict(type="ss", server="demo.example.org", port=32000)])
        self.mock(m.apps, "active", return_value={})
        for lang in ("zh", "en", "ru"):
            m.language = lang
            expected = set(m.main_choices()[0])
            for width, height in [(32, 58), (44, 27), (76, 18), (80, 24), (104, 35), (132, 60)]:
                with self.subTest(lang=lang, width=width, height=height):
                    raw = self.output(width, height, m.menu)
                    text = ANSI.sub("", raw)
                    self.assertFalse(set("↗⇄◇✓◎↻≋■▤◉▦▣✦◫⟳✚◆⇆×←›") & set(text))
                    self.assertCountEqual(KEY.findall(text), expected)
                    starts = set()
                    for line in text.splitlines():
                        self.assertLess(cell_width(line), width, line)
                        for match in KEY.finditer(line):
                            starts.add(cell_width(line[:match.start()]))
                    limit = min(width - 1, 108)
                    self.assertEqual(starts, {2 + i * (limit // len(starts)) for i in range(len(starts))})
                    with patch.dict(os.environ, NO_COLOR="1"):
                        plain = self.output(width, height, m.menu)
                    self.assertEqual(text, plain)

    def test_long_urls_never_break_a_vertical_border_or_insert_spaces(self):
        url = "https://panel.example.org/p/" + "a" * 48
        self.mock(m.apps, "address_rows", return_value=[("Komari", url), ("Site", "https://www.example.org")])
        small = ANSI.sub("", self.output(45, 30, lambda: m.apps.address_box(self.root)))
        self.assertIn(url, small)
        self.assertNotIn("│", small)
        wide = ANSI.sub("", self.output(112, 30, lambda: m.apps.address_box(self.root)))
        self.assertIn(url, wide)
        self.assertIn("│", wide)
        self.assertEqual({cell_width(s) for s in wide.splitlines()}, {108})
