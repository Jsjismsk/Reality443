"""Official metadata, binary verification and transactional manager updates."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

from src import manager as m


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock(m, "language", "en")
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m.time, "sleep")
        self.request = self.mock(m.urllib.request, "urlopen", side_effect=self.response)
        self.target = self.base / "r443"
        self.mock(m.releases, "manager_path", self.target)
        self.marker = m.releases.marker
        self.initial = self.marker + b'print("old")\n'
        self.target.write_bytes(self.initial)
        self.target.chmod(0o755)
        self.set_release("Jsjismsk/Reality443", "v2.1.0", "r443", self.marker + b'print("2.1.0")\n')

    def set_release(self, repo, tag, name, binary):
        self.binary = binary
        self.release = "https://api.github.com/repos/" + repo + "/releases/latest"
        self.url = f"https://github.com/{repo}/releases/download/{tag}/{name}"
        self.asset = {"state": "uploaded", "name": name, "browser_download_url": self.url,
                      "digest": "sha256:" + hashlib.sha256(binary).hexdigest()}
        self.data = {"tag_name": tag, "assets": [self.asset], "draft": False, "prerelease": False}

    def response(self, req, **kwargs):
        url = req if isinstance(req, str) else req.full_url
        self.assertIn(url, (self.url, self.release))
        result = io.BytesIO(self.binary if url == self.url else json.dumps(self.data).encode())
        result.url = url
        return result

    def test_exact_upstream_names_for_both_platforms(self):
        program = b'#!/bin/sh\n'
        for name, version, filename in (("xray", "28.1.1", "Xray-linux-{}.zip"),
                                        ("caddy", "2.15.1", "caddy_2.15.1_linux_{}.tar.gz"),
                                        ("realm", "3.1.2", "realm-{}-unknown-linux-musl.tar.gz")):
            buf = io.BytesIO()
            if name == "xray":
                with zipfile.ZipFile(buf, "w") as z:
                    z.writestr(name, program)
            else:
                with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                    member = tarfile.TarInfo(name)
                    member.size = len(program)
                    tar.addfile(member, io.BytesIO(program))
            for machine, (x, _, go, _) in m.artifacts.items():
                m.platform.machine.return_value = machine
                arch = {"caddy": go, "realm": machine, "xray": x}[name]
                self.set_release(m.releases.upstream[name][0], "v" + version, filename.format(arch), buf.getvalue())
                with self.subTest(name=name, machine=machine), patch.object(m, "sub", return_value=name + " " + version):
                    m.releases.install(name, self.base)
                    self.assertEqual((self.base / name).read_bytes(), program)

    def test_new_ss_uses_verified_pair_and_keeps_protocol_edits_offline(self):
        self.mock(m, "root", self.base)
        self.mock(m, "clients", return_value=[dict(type="ss")])
        self.mock(m, "sub", return_value="shadowsocks 1.90.1")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as tar:
            for file in ("ssserver", "sslocal"):
                data = file.encode()
                item = tarfile.TarInfo(file)
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        self.set_release("shadowsocks/shadowsocks-rust", "v1.90.1",
                         "shadowsocks-v1.90.1.aarch64-unknown-linux-musl.tar.xz", buf.getvalue())
        (self.base / "xray").touch()
        m.stage_shadowsocks(self.base, [{"type": "ss"}])
        self.assertEqual(m.ss_receipt(self.base)["version"], "1.90.1")
        (self.base / "domain").touch()
        self.request.reset_mock()
        tmp = self.base / "staged"
        tmp.mkdir()
        self.assertEqual(m.stage_shadowsocks(tmp, [{"type": "ss"}]), ["ss_runtime.py"])
        self.request.assert_not_called()

    def test_archive_cannot_smuggle_symlinks_or_duplicate_binaries(self):
        for kind in ("symlink", "duplicate", "traversal"):
            path = self.base / kind
            with tarfile.open(path, "w") as tar:
                member = tarfile.TarInfo("../caddy" if kind == "traversal" else "caddy")
                member.size = 1
                if kind == "symlink":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/bin/sh"
                tar.addfile(member, io.BytesIO(b"x"))
                if kind == "duplicate":
                    tar.addfile(member, io.BytesIO(b"x"))
            with self.assertRaises(RuntimeError):
                m.releases.extract(path, self.base / "caddy", "caddy")
            self.assertFalse((self.base / "caddy").exists())

    def test_cli_update_replaces_only_r443(self):
        settings = self.base / "config"
        settings.write_text("keep")
        shortcut = self.base / "r4"
        shortcut.symlink_to(self.target)
        self.assertTrue(m.action("update"))
        self.assertEqual(self.target.read_bytes(), self.binary)
        self.assertTrue(shortcut.is_symlink())
        self.assertEqual(settings.read_text(), "keep")
        self.assertEqual(set(self.base.iterdir()), {settings, shortcut, self.target})

    def test_noop_or_downgrade_never_downloads(self):
        for version in (m.VERSION, "1.0.0"):
            self.request.reset_mock()
            self.set_release("Jsjismsk/Reality443", "v" + version, "r443", b"unused")
            self.assertFalse(m.releases.update())
            self.request.assert_called_once()
            self.assertEqual(self.target.read_bytes(), self.initial)

    def test_invalid_upstream_data_never_executes_an_update(self):
        with patch.object(m, "sub", side_effect=AssertionError("untrusted program")):
            for bad in ({"draft": True}, {"prerelease": True}, {"tag_name": "main"},
                        {"assets": [self.asset, self.asset]}, {"assets": []},
                        {"assets": [dict(self.asset, browser_download_url="https://example.org/r443")]}):
                with patch.dict(self.data, bad), self.assertRaises(RuntimeError):
                    m.releases.update()
            self.binary += b'wrong'
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                m.releases.update()
        self.assertEqual(self.target.read_bytes(), self.initial)

    def test_transient_connection_is_retried_and_rate_limit_does_not_downgrade(self):
        self.request.side_effect = [urllib.error.URLError("sensitive"), self.response(
            m.urllib.request.Request(self.release))]
        self.assertEqual(m.releases.latest("Jsjismsk/Reality443", "r443", "2.0.0")[0], "v2.1.0")
        self.request.side_effect = urllib.error.HTTPError(self.release, 403, "sensitive", {}, None)
        with self.assertRaisesRegex(RuntimeError, "rate limit"):
            m.releases.update()
        self.assertNotIn("sensitive", self.out.getvalue())
        self.assertEqual(self.target.read_bytes(), self.initial)

    def test_version_and_post_install_failures_restore_the_manager(self):
        for results in (["2.0.0"], ["2.1.0", "", RuntimeError("rollback")]):
            with patch.object(m, "sub", side_effect=results), self.assertRaises(RuntimeError):
                m.releases.update()
            self.assertEqual(self.target.read_bytes(), self.initial)
            self.assertEqual(list(self.base.iterdir()), [self.target])

    def test_unmanaged_manager_and_symlink_are_preserved(self):
        self.target.write_bytes(b"other")
        with self.assertRaises(RuntimeError):
            m.releases.update()
        other = self.base / "other"
        self.target.rename(other)
        self.target.symlink_to(other)
        with self.assertRaises(RuntimeError):
            m.releases.update()
        self.assertEqual(other.read_bytes(), b"other")
        self.request.assert_not_called()

    def test_download_rejects_non_github_redirects_before_writing(self):
        for url in ("http://github.com/file", "https://github.com.invalid/file", "https://github.com@bad.invalid/file"):
            response = io.BytesIO(self.binary)
            response.url = url
            self.request.side_effect = [response]
            with self.assertRaisesRegex(RuntimeError, "redirect"):
                m.download(self.url, self.asset["digest"][7:], self.base / "out")
            self.assertFalse((self.base / "out").exists())
