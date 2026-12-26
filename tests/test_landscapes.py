"""Checks for the bundled static site and the offline registrable-domain label."""

import contextlib
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse

from src import manager as m
from src.site_build import compile_site


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()
        self.h1 = 0

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == "h1":
            self.h1 += 1
        if "id" in data:
            if data["id"] in self.ids:
                raise AssertionError("duplicate HTML id")
            self.ids.add(data["id"])
        if tag == "img" and "alt" not in data:
            raise AssertionError("missing alternative text")
        for attr in ("href", "src"):
            if attr in data:
                self.links.append((tag, data[attr]))


class Website(unittest.TestCase):
    def test_public_suffix_and_brand(self):
        for domain, brand in [
            ("www.pineatlas.com", "Pineatlas"), ("PINEATLAS.com.", "Pineatlas"),
            ("a.b.blue-river.co.uk", "Blue River"), ("dev.gallery.fir.com.cn", "Fir"),
            ("docs.forest.github.io", "Forest"), ("www.shore.pages.dev", "Shore"),
            ("read.city.kawasaki.jp", "City"), ("z.a.b.ck", "A"),
            ("www.xn--bcher-kva.de", "Bücher"), ("192.0.2.1", "Landscape"),
        ]:
            with self.subTest(domain=domain):
                self.assertEqual(m.site_brand(domain), brand)

    def test_all_twenty_pages_local_resources_navigation_and_credits(self):
        data = m.site_documents("docs.pineatlas.com")
        pages = {key: Resources() for key in data if key.endswith(".html")}
        self.assertEqual(len(pages), 20)
        for path, tree in pages.items():
            page = data[path].decode()
            tree.feed(page)
            self.assertEqual(tree.h1, 1, path)
            self.assertIn("Pineatlas", page)
            self.assertNotIn("@@", page)
            self.assertNotIn("@ASSETS@", page)
            self.assertNotIn("Reality443", page)
            self.assertNotIn("r4-token", page)
            self.assertNotIn("Komari", page)
            self.assertIn("connect-src 'none'", page)
        for path, tree in pages.items():
            for tag, address in tree.links:
                parsed = urllib.parse.urlsplit(address)
                if parsed.netloc:
                    self.assertEqual(tag, "a")
                    self.assertEqual(parsed.scheme, "https")
                    self.assertEqual(parsed.hostname, "www.nps.gov")
                    continue
                file = posixpath.normpath(posixpath.join(posixpath.dirname(path), parsed.path)) if parsed.path else path
                self.assertIn(file, data, path)
                if parsed.fragment and parsed.fragment != "top":
                    self.assertIn(parsed.fragment, pages[file].ids, path)
        photos = json.loads((Path(__file__).parents[1] / "src/site/images.json").read_text())
        credits = data["field/sources.html"].decode()
        self.assertEqual(set(photos), {Path(key).stem for key in data if key.endswith(".webp")})
        for key, photo in photos.items():
            self.assertIn(photo["source"], credits)
            self.assertIn(photo["credit"], credits)
            self.assertEqual(data[f"field/images/{key}.webp"][8:12], b"WEBP")
        self.assertEqual(compile_site()["field/journal.js"], data["field/journal.js"])

    def test_standalone_contents_equal_source(self):
        program = Path(__file__).resolve().parents[1] / "r443"
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp)
            code = ("import runpy,sys,pathlib; sys.argv=[sys.argv[1]]; "
                    "app=runpy.run_path(sys.argv[0]); "
                    "app['create_gallery'](pathlib.Path.cwd(),'www.pineatlas.com')")
            subprocess.run([sys.executable, "-I", "-c", code, program], cwd=dst, check=True)
            files = m.site_documents("pineatlas.com")
            self.assertEqual({p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file()}, set(files))
            for rel, content in files.items():
                self.assertEqual((dst / rel).read_bytes(), content)
                self.assertEqual((dst / rel).stat().st_mode & 0o777, 0o644)

    def test_restore_failure_reverts_added_assets_and_preserves_foreign_folder(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            (root / "www").mkdir()
            (root / "domain").write_text("site.example.org")
            (root / "caddy.json").touch()
            page = root / "www/index.html"
            page.write_text("original")
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch.object(m, "root", root))
            stack.enter_context(patch.object(m, "choose", return_value="2"))
            stack.enter_context(patch.object(m, "page", side_effect=RuntimeError("unreachable")))
            with self.assertRaisesRegex(RuntimeError, "unreachable"):
                m.site_menu()
            self.assertEqual(page.read_text(), "original")
            field = page.parent / "field"
            self.assertFalse(field.exists())
            field.mkdir()
            (field / "reference.txt").write_text("private test")
            with self.assertRaises(RuntimeError):
                m.site_menu()
            self.assertEqual((field / "reference.txt").read_text(), "private test")
            self.assertEqual(page.read_text(), "original")

    def test_tty_menu_is_bounded_and_includes_address_and_color(self):
        clients = [{"type": "ss", "server": "app.example.org", "port": 21111}]
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            d = Path(tmp) / "node"
            d.mkdir()
            (d / "domain").write_text("app.example.org")
            for name, value in (("root", d), ("relay", d / "relay")):
                stack.enter_context(patch.object(m, name, value))
            stack.enter_context(patch.object(m, "clients", return_value=clients))
            stack.enter_context(patch.object(m, "ask", return_value="0"))
            stack.enter_context(patch.object(m, "rc", return_value=0))
            stack.enter_context(patch.dict(os.environ, {"TERM": "xterm-256color", "COLORFGBG": "15;0"}))
            os.environ.pop("NO_COLOR", None)
            for lang in ("en", "ru", "zh"):
                for width in (44, 54, 80, 120):
                    out = io.StringIO()
                    out.isatty = lambda: True
                    with patch.object(m, "language", lang), contextlib.redirect_stdout(out), \
                            patch.object(m.shutil, "get_terminal_size", return_value=os.terminal_size((width, 24))):
                        m.menu()
                    raw = out.getvalue()
                    self.assertIn("app.example.org:21111", raw)
                    self.assertIn("\x1b[", raw)
                    self.assertIn("[P]", raw)
                    self.assertFalse(set("↗⇄◇✓◎↻≋■▤◉▦▣✦◫⟳✚◆⇆×←›") & set(raw))
                    for line in re.sub(r"\x1b\[[0-9;]*m", "", raw).splitlines():
                        self.assertLess(m.cell_width(line), width, line)
