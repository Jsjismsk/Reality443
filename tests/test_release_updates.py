"""Public release checks, user confirmation and update boundaries."""

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m
from src import updates as up


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock(m, "VERSION", "1.9.9")
        self.mock(m, "language", "en")
        self.mock(os, "geteuid", return_value=0)
        self.mock(m.bundle, "folder", self.temp / "store")
        self.mock(m.bundle, "bin_dir", self.temp / "bin")
        self.mock(m.bundle, "paths", return_value=[])
        self.mock(m.platform, "machine", return_value="x86_64")
        _, self.rows = m.bundle.inventory_data()
        self.rows[0]["installed"] = [dict(unit="r443-xray", version="v1.0.1", sha256="1" * 64)]
        self.mock(m.bundle, "inventory_data", side_effect=lambda: (True, copy.deepcopy(self.rows)))
        self.mock(m.bundle, "verify")
        self.local = self.mock(m.bundle, "upgrade", side_effect=AssertionError("local update"))
        self.mock(m.bundle, "trusted", return_value=True)
        self.mock(m.apps, "require_independent_session")
        self.mock(m, "locked", side_effect=AssertionError("outer lock"))
        self.mock(m, "choose", return_value="0")
        self.mock(m.os, "execv")
        self.mock(m.sp, "run", side_effect=AssertionError("unexpected command"))
        self.fetch = self.mock(m.updates, "fetch", side_effect=self.download)
        self.tag = "v1.10.0"
        self.release()

    def release(self, components=None):
        tag = self.tag
        package = m.updates.asset_names(tag)[2]
        catalog = json.dumps(components or m.COMPONENTS).encode()
        self.files = {
            package: b"package",
            "components.json": catalog,
            "install.sh": (
                "#!/bin/sh\n# Reality443 | Linux\n"
                + f"version='{tag[1:]}'\nfull_sha='{digest(b'package')}'\n"
                + f"components_sha='{digest(catalog)}'\n"
            ).encode(),
        }
        self.metadata = dict(
            tag_name=tag,
            draft=False,
            prerelease=False,
            html_url=f"{up.R4_RELEASES}/tag/{tag}",
            assets=[
                dict(
                    name=name,
                    size=len(data),
                    digest="sha256:" + digest(data),
                    state="uploaded",
                    browser_download_url=f"{up.R4_RELEASES}/download/{tag}/{name}",
                )
                for name, data in self.files.items()
            ],
        )

    def download(self, url, limit):
        if url == up.R4_LATEST_API:
            return json.dumps(self.metadata).encode()
        prefix = f"{up.R4_RELEASES}/download/{self.tag}/"
        self.assertTrue(url.startswith(prefix))
        return self.files[url[len(prefix) :]]

    def test_check_uses_numeric_versions_and_one_pinned_catalog(self):
        m.main(["check-update", "--json"])
        report = json.loads(self.output.getvalue())
        self.assertEqual(report["current"], "1.9.9")
        self.assertEqual(report["latest"], "1.10.0")
        self.assertTrue(report["update_available"])
        self.assertTrue(report["programs"][0]["changed"])
        self.assertFalse(report["programs"][1]["changed"])
        self.assertEqual(self.fetch.call_count, 2)
        m.sp.run.assert_not_called()
        m.choose.assert_not_called()

    def test_check_and_cancel_never_downloads_installer(self):
        m.updates.run(interactive=True)
        self.assertIn("v1.10.0", self.output.getvalue())
        self.assertIn("v1.9.9", self.output.getvalue())
        self.assertEqual(self.fetch.call_count, 2)
        m.apps.require_independent_session.assert_not_called()

    def test_main_menu_reaches_remote_check(self):
        self.mock(m, "front_active", return_value=False)
        self.mock(m, "node_ready", return_value=False)
        self.mock(m, "node_menu", side_effect=["E", "0"])
        self.mock(m.bundle, "inventory")
        m.choose.side_effect = ["3", "0"]
        m.menu()
        self.assertEqual(self.fetch.call_count, 2)
        self.local.assert_not_called()
        self.assertIn("Update R4", m.choose.call_args_list[-1].args[1]["1"])

    def test_rejects_ambiguous_unstable_malformed_and_redirected_assets(self):
        original = copy.deepcopy(self.metadata)
        for case in (
            "prerelease",
            "draft",
            "tag_name",
            "html_url",
            "digest",
            "state",
            "url",
            "duplicate",
            "missing",
            "size",
        ):
            with self.subTest(case=case):
                self.metadata = copy.deepcopy(original)
                item = self.metadata["assets"][0]
                if case in ("prerelease", "draft"):
                    self.metadata[case] = True
                elif case in ("tag_name", "html_url"):
                    self.metadata[case] = "v1.11.0-rc1"
                elif case == "duplicate":
                    self.metadata["assets"].append(item)
                elif case == "missing":
                    self.metadata["assets"].pop()
                elif case == "url":
                    item["browser_download_url"] = "https://other.example/install.sh"
                elif case == "size":
                    item["size"] = 0
                else:
                    item[case] = None
                self.fetch.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "metadata"):
                    m.updates.run(apply=True)
                self.assertEqual(self.fetch.call_count, 1)

    def test_catalog_integrity_and_filenames(self):
        for case in ("hash", "repo", "version", "arch", "digest", "missing"):
            with self.subTest(case=case):
                data = copy.deepcopy(m.COMPONENTS)
                if case in ("repo", "version"):
                    data["caddy"][case] = "unexpected"
                if case == "digest":
                    data["caddy"]["builds"]["amd64"]["programs"]["caddy"]["sha256"] = "1"
                if case == "arch":
                    del data["xray"]["builds"]["amd64"]
                if case == "missing":
                    del data["xray"]
                self.release(data)
                if case == "hash":
                    self.files["components.json"] += b" "
                with self.assertRaisesRegex(RuntimeError, "metadata"):
                    m.updates.run(apply=True)
                m.sp.run.assert_not_called()

    def test_release_redirects_are_limited_to_https_github_files(self):
        for url in (
            "file:///tmp/source",
            "https://elsewhere.example/",
            "http://github.com/",
            "https://github.com@elsewhere.example",
        ):
            with self.assertRaises(ValueError):
                up.ReleaseRedirect().redirect_request(None, None, 302, None, None, url)

    def test_shared_api_rate_limit_uses_official_manifest_only(self):
        def mirror(url, limit):
            if url == up.R4_LATEST_API:
                raise OSError("API limit")
            if url.endswith("/SHA256SUMS"):
                self.assertEqual(url, up.R4_RELEASES + "/latest/download/SHA256SUMS")
                return "".join(
                    digest(data) + "  " + name + "\n" for name, data in self.files.items()
                ).encode()
            return self.download(url, limit)

        self.fetch.side_effect = mirror
        m.updates.run(as_json=True)
        self.assertEqual(json.loads(self.output.getvalue())["latest"], "1.10.0")
        self.fetch.side_effect = OSError("private diagnostic token")
        with self.assertRaisesRegex(RuntimeError, "Cannot reach") as caught:
            m.updates.run()
        self.assertNotIn("token", str(caught.exception))
        self.assertNotIn("token", self.output.getvalue())

    def test_no_downgrade_or_reinstall_when_up_to_date(self):
        self.rows[0]["installed"] = []
        for version in ("1.10.0", "1.11.0"):
            m.VERSION = version
            for row in self.rows:
                if row["key"].startswith("r4-"):
                    row["version"] = version
            m.main(["update"])
        self.assertIn("up to date", self.output.getvalue())
        self.assertIn("Downgrades", self.output.getvalue())
        m.sp.run.assert_not_called()

    def test_matching_release_repairs_damaged_cache_remotely(self):
        m.VERSION = "1.10.0"
        for row in self.rows:
            row["installed"] = []
            if row["key"].startswith("r4-"):
                row["version"] = m.VERSION
        m.bundle.verify.side_effect = RuntimeError("checksum")
        install = self.mock(m.updates, "install")
        m.main(["update"])
        install.assert_called_once()
        self.local.assert_not_called()

    def test_bad_installer_and_mismatched_full_digest_do_not_run(self):
        for case in ("changed", "header", "version", "digest", "catalog"):
            with self.subTest(case=case):
                self.release()
                data = self.files["install.sh"]
                if case == "changed":
                    data += b"\n"
                elif case == "header":
                    data = data[2:]
                elif case == "version":
                    data = data.replace(b"1.10.0", b"1.10.1")
                elif case == "catalog":
                    data = data.replace(digest(self.files["components.json"]).encode(), b"d" * 64)
                else:
                    data = data.replace(digest(b"package").encode(), b"a" * 64)
                self.files["install.sh"] = data
                if case != "changed":
                    self.metadata["assets"][-1]["digest"] = "sha256:" + digest(data)
                with self.assertRaisesRegex(RuntimeError, "metadata"):
                    m.main(["update"])
                m.sp.run.assert_not_called()

    def test_upgrade_uses_validated_private_file_then_new_manager_and_no_old_menu(self):
        temporary = []

        def invoked(cmd, **kw):
            if cmd[0] == "/bin/sh":
                path = Path(cmd[1])
                temporary.append(path)
                self.assertEqual(path.read_bytes(), self.files["install.sh"])
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(cmd[2:], ["--upgrade"])
                self.assertNotIn("shell", kw)
                self.assertEqual(kw["stdin"], subprocess.DEVNULL)
                return subprocess.CompletedProcess(cmd, 0)
            self.assertEqual(Path(cmd[0]), m.bundle.bin_dir / "r443")
            data = (
                b"1.10.0\n"
                if cmd[1:] == ["version"]
                else json.dumps(
                    dict(verified=True, release="1.10.0", programs=[{"installed": []}])
                ).encode()
            )
            return subprocess.CompletedProcess(cmd, 0, data)

        m.sp.run.side_effect = invoked
        m.choose.return_value = "1"
        m.updates.run(interactive=True)
        self.assertFalse(temporary[0].exists())
        self.assertEqual(m.sp.run.call_count, 3)
        m.os.execv.assert_called_once()
        m.apps.require_independent_session.assert_called_once()

    def test_installation_or_post_check_failure_does_not_announce_success(self):
        for case in ("installer", "version", "failed_check", "missing_program", "old_binary"):
            with self.subTest(case=case):
                self.output.truncate(0)
                self.output.seek(0)
                info = dict(
                    verified=case != "failed_check", release="1.10.0", programs=[{"installed": []}]
                )
                if case == "missing_program":
                    info["programs"] = []
                if case == "old_binary":
                    info["programs"] = [dict(sha256="b", installed=[dict(sha256="a")])]
                m.sp.run.side_effect = [
                    subprocess.CompletedProcess([], int(case == "installer")),
                    subprocess.CompletedProcess([], 0, b"1.9.9" if case == "version" else b"1.10.0"),
                    subprocess.CompletedProcess([], 0, json.dumps(info).encode()),
                ]
                with self.assertRaises(RuntimeError):
                    m.main(["update"])
                self.assertNotIn("bundled files verified", self.output.getvalue())
                m.os.execv.assert_not_called()

    def test_unknown_flags_and_own_terminal_fail_before_download(self):
        for args in (["update", "--local"], ["check-update", "--apply"], ["certs", "refresh"]):
            with self.assertRaises(RuntimeError):
                m.main(args)
        self.fetch.assert_not_called()
        m.apps.require_independent_session.side_effect = RuntimeError("independent session")
        with self.assertRaisesRegex(RuntimeError, "independent session"):
            m.main(["update"])
        self.assertEqual(self.fetch.call_count, 2)
