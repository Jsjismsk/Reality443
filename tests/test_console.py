import contextlib
import io
import json
import os
import re
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from urllib.parse import urlsplit

from src import manager as m

BASE = Path(__file__).resolve().parents[1]


class Console(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.temp = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.output = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        scope.enter_context(patch.dict(os.environ, {}, clear=False))
        os.environ.pop("R4_LANG", None)
        self.mock(m, "root", self.temp)
        self.mock(m, "LANG_FILE", self.temp / "language")
        self.mock(m, "language", "en")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "guard", self.temp / "security")
        self.mock(m, "relay", self.temp / "relay")
        self.mock(m, "pending", self.temp / "pending")
        self.mock(m, "sub", return_value="")

    def test_locale_persistence(self):
        self.assertEqual(m.preferred_language(), "en")
        self.mock(m.os, "geteuid", return_value=0)
        m.set_language("ru")
        os.environ.pop("R4_LANG")
        self.assertEqual(m.preferred_language(), "ru")
        self.assertEqual(m.tr("Language"), "\u042f\u0437\u044b\u043a")
        with self.assertRaises(RuntimeError):
            m.set_language("xx")
        self.assertEqual(m.LANG_FILE.read_text(), "ru\n")
        with patch.dict(os.environ, R4_LANG="zh"):
            self.assertEqual(m.preferred_language(), "zh")
        self.assertEqual(m.preferred_language(), "ru")

    def test_standalone_languages(self):
        for lang, label in [
            ("en", "Interactive menu"),
            ("zh", "\u5f69\u8272\u83dc\u5355"),
            (
                "ru",
                "\u0418\u043d\u0442\u0435\u0440\u0430\u043a\u0442\u0438\u0432\u043d\u043e\u0435 \u043c\u0435\u043d\u044e",
            ),
        ]:
            output = subprocess.check_output(
                [sys.executable, "-I", BASE / "r443", "help"],
                text=True,
                env=dict(os.environ, R4_LANG=lang),
            )
            self.assertIn(label, output)
            self.assertIn("r4 lang", output)
            self.assertNotIn("\033", output)
            self.assertIn("r4 tune-fq", output)

    def test_menu_state(self):
        with patch.object(m, "ask", return_value="0"):
            for lang in ["en", "zh", "ru"]:
                m.language = lang
                m.menu()
                self.assertIn(m.tr("Language  ·  EN / ZH / RU"), self.output.getvalue())
                self.assertIn(m.tr("Install Controller"), self.output.getvalue())
                self.assertIn(m.tr("Install Agent"), self.output.getvalue())
                self.output.seek(0)
                self.output.truncate()

    def test_catalog(self):
        def fields(text):
            return sorted(
                (f, s) for _, f, s, _ in string.Formatter().parse(text) if f is not None
            )

        for k, v in m.LOCALES.items():
            self.assertEqual(len(v), 2)
            for text in v:
                self.assertEqual(fields(k), fields(text), k)
        self.assertGreater(len(m.LOCALES), 350)

    def test_fq_integration(self):
        self.mock(m, "netfiles")
        self.mock(m.shutil, "which", return_value="/sbin/tc")
        tcp = self.mock(m, "tcp")
        run = self.mock(m.sp, "run", return_value=Mock(returncode=0))
        m.optimize("fq")
        self.assertEqual(
            [a.args[0] for a in tcp.call_args_list], ["plan-fq", "apply-fq"]
        )
        self.assertEqual(run.call_args.args[0][-1], "apply-fq")

    def test_rollback_on_tcp_error(self):
        self.mock(m, "netfiles")
        self.mock(m.shutil, "which", return_value="/sbin/tc")
        self.mock(m, "tcp", side_effect=[None, RuntimeError("blocked")])
        run = self.mock(m.sp, "run", return_value=Mock(returncode=0))
        with self.assertRaisesRegex(RuntimeError, "blocked"):
            m.optimize("fq")
        self.assertEqual(
            [c.args[0][-1] for c in run.call_args_list], ["apply-fq", "undo"]
        )

    def test_test_link_preserves_tls(self):
        m.generate(self.temp, "node.example.org", "xray", "xhttp")
        normal = m.local_links(self.temp)[0]
        self.mock(m, "check_dns", return_value=["192.0.2.10"])
        address = m.ip_test_link(self.temp)
        before, after = map(urlsplit, [normal, address])
        self.assertEqual(after.hostname, "192.0.2.10")
        self.assertEqual(before.query, after.query)
        self.assertIn("security=tls", after.query)
        self.assertIn("sni=node.example.org", after.query)
        self.assertEqual(before.username, after.username)
        self.assertNotEqual(before.fragment, after.fragment)
        self.assertEqual(normal, m.local_links(self.temp)[0])
