"""Exercise installation, caching and failure handling without network access."""

import contextlib
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m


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
        self.fetch = self.patch(m.urllib.request, "urlopen", side_effect=self.response)
        files = {"ssserver": b"server", "sslocal": b"local"}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        self.package = buf.getvalue()
        self.pins = {name: digest(data) for name, data in files.items()}
        self.pins["archive"] = digest(self.package)
        self.patch(m, "SS_RELEASES", {"x86_64": self.pins})
        self.latest = self.patch(m.releases, "latest", return_value=(
            "v" + m.SS_VERSION, self.pins["archive"], "https://github.com/shadowsocks/shadowsocks-rust/releases/"
            f"download/v{m.SS_VERSION}/shadowsocks-v{m.SS_VERSION}.x86_64-unknown-linux-musl.tar.xz",
        ))

    def response(self, url, timeout):
        self.assertEqual(url, "https://github.com/shadowsocks/shadowsocks-rust/releases/"
                         f"download/v{m.SS_VERSION}/shadowsocks-v{m.SS_VERSION}.x86_64-unknown-linux-musl.tar.xz")
        stream = io.BytesIO(self.package)
        stream.url = url
        return stream

    def test_install_on_demand_and_reuse_verified_files(self):
        self.assertEqual(m.stage_shadowsocks(self.stage, [{"type": "vless"}]), [])
        self.fetch.assert_not_called()
        (self.root / "xray").touch()
        names = m.stage_shadowsocks(self.stage, [{"type": "ss"}])
        self.assertEqual(names, ["ssserver", "sslocal", "ss-release.json", "ss_runtime.py"])
        self.assertEqual(self.version.call_count, 2)
        for name in names:
            (self.stage / name).rename(self.root / name)
        self.assertEqual((self.root / "ss_runtime.py").read_text(), m.SS_RUNTIME)
        clients = [{"type": "vless", "r4-exit-ss": "configured"}]
        self.patch(m, "node_ready", return_value=True)
        self.patch(m, "clients", return_value=[{"type": "ss"}])
        cached = self.base / "cached"
        cached.mkdir()
        self.assertEqual(m.stage_shadowsocks(cached, clients), ["ss_runtime.py"])
        self.fetch.assert_called_once()
        (self.root / "sslocal").write_bytes(b"modified")
        self.assertEqual(m.stage_shadowsocks(self.stage, clients), names)
        self.assertEqual(self.fetch.call_count, 2)
        self.assertEqual((self.root / "sslocal").read_bytes(), b"modified")
        self.assertEqual((self.stage / "sslocal").read_bytes(), b"local")

    def test_archive_digest_checked_before_extracting(self):
        self.package += b"wrong"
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
