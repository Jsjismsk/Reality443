"""Exercise installation, caching and failure handling without network access."""

import contextlib
import hashlib
import gzip
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m
from src import offline


def digest(data):
    return hashlib.sha256(data).hexdigest()


class RustInstall(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.base / "installed"
        self.root.mkdir()
        self.stage = self.base / "staged"
        self.stage.mkdir()
        self.patch = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.patch(m, "root", self.root)
        self.patch(m, "language", "en")
        self.patch(m, "say")
        self.patch(m.platform, "machine", return_value="x86_64")
        self.version = self.patch(m, "sub", return_value="shadowsocks " + m.SS_VERSION)
        home = self.base / "cache"
        home.mkdir(mode=0o700)
        (home / "programs").mkdir(mode=0o700)
        self.patch(m, "bundle", offline.OfflineBundle(m, home))
        files = {"ssserver": b"server", "sslocal": b"local"}
        self.pins = {key: digest(body) for key, body in files.items()}
        self.patch(m, "SS_RELEASES", {"x86_64": self.pins})
        specs = {k: dict(sha256=digest(b), size=len(b)) for k, b in files.items()}
        self.patch(m, "offline_programs", return_value=specs)
        self.patch(offline, "offline_programs", return_value=specs)
        for key, data in files.items():
            (home / "programs" / (key + ".gz")).write_bytes(gzip.compress(data))
        self.fetch = self.patch(m.bundle, "materialize", wraps=m.bundle.materialize)

    def test_install_on_demand_and_reuse_verified_files(self):
        self.assertEqual(m.stage_shadowsocks(self.stage, [{"type": "vless"}]), [])
        self.fetch.assert_not_called()
        (self.root / "xray").touch()
        names = m.stage_shadowsocks(self.stage, [{"type": "ss"}])
        self.assertEqual(names, ["ssserver", "sslocal", "ss_runtime.py"])
        self.assertEqual(self.version.call_count, 2)
        for name in names:
            (self.stage / name).rename(self.root / name)
        self.assertEqual((self.root / "ss_runtime.py").read_text(), m.SS_RUNTIME)
        clients = [{"type": "vless", "r4-exit-ss": "configured"}]
        cached = self.base / "cached"
        cached.mkdir()
        self.assertEqual(m.stage_shadowsocks(cached, clients), ["ss_runtime.py"])
        self.assertEqual(self.fetch.call_count, 2)
        (self.root / "sslocal").write_bytes(b"modified")
        self.assertEqual(m.stage_shadowsocks(self.stage, clients), names)
        self.assertEqual(self.fetch.call_count, 4)
        self.assertEqual((self.root / "sslocal").read_bytes(), b"modified")
        self.assertEqual((self.stage / "sslocal").read_bytes(), b"local")

    def test_archive_digest_checked_before_extracting(self):
        (self.base / "cache/programs/ssserver.gz").write_bytes(gzip.compress(b"wrong"))
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            m.stage_shadowsocks(self.stage, [{"type": "ss"}])
        self.version.assert_not_called()
        self.assertFalse(list(self.stage.iterdir()))

    def test_binary_digest_checked_before_executing(self):
        self.pins["ssserver"] = "0" * 64
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            m.stage_shadowsocks(self.stage, [{"type": "ss"}])
        self.version.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_wrong_binary_version_stops_installation(self):
        self.version.return_value = "shadowsocks 0.0.0"
        with self.assertRaisesRegex(RuntimeError, "version"):
            m.stage_shadowsocks(self.stage, [{"type": "ss"}])
        self.assertFalse(list(self.root.iterdir()))

    def test_unsafe_cache_and_symlinks_are_rejected(self):
        binary = self.root / "ssserver"
        binary.write_bytes(b"server")
        for mode, ok in ((0o755, True), (0o777, False), (0o644, False)):
            binary.chmod(mode)
            self.assertEqual(m.ss_binary_ok(binary, self.pins["ssserver"]), ok)
        binary.chmod(0o755)
        alias = self.stage / "alias"
        alias.symlink_to(binary)
        self.assertFalse(m.ss_binary_ok(alias, self.pins["ssserver"]))
