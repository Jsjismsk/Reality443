"""R4 2.x boot policy, project ownership and cleanup tests."""

import contextlib
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m


class Lifecycle(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.base = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.out = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.mock(m, "language", "en")
        self.mock(m, "root", self.base / "node")
        self.mock(m, "relay", self.base / "relay")
        self.mock(m, "guard", self.base / "security")
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.system, "reload")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "sub", side_effect=AssertionError("unplanned system change"))
        self.mock(m.sp, "run", side_effect=AssertionError("unplanned process"))
        self.mock(m.projects, "home", self.base / "home")
        self.mock(m.lifecycle, "device_check", return_value=True)
        self.units = self.base / "units"
        self.units.mkdir()

    def node(self):
        m.root.mkdir()
        (m.root / "managed").write_text("reality443-node-v2\n")
        (m.root / "domain").write_text("node.example.test")
        (m.root / "caddy.json").touch()
        for n in m.units:
            p = self.units / (n + ".service")
            p.write_text("# Managed by Reality443\nExecStart=/opt/reality443/fixture\n")
        self.mock(m.system, "path", side_effect=lambda n: self.units / (n + ".service"))

    def site(self):
        data = dict(kind="static", value="project", domain="web.example.test", enabled=True)
        m.projects.prepare_base()
        with m.projects.webroot(data):
            m.projects.save([data], False)
        return m.projects.home / "project"

    def test_check_reports_runtime_and_startup_independently(self):
        self.node()
        self.mock(m.system, "enabled", side_effect=lambda n: n != "r443-web")
        m.rc.side_effect = lambda n, action: 32 if n == "r443-xray" else 0
        with self.assertRaisesRegex(RuntimeError, "r443-web.*r443-xray"):
            m.lifecycle.report(strict=True)
        self.assertIn("Disabled", self.out.getvalue())
        self.assertIn("Check needed", self.out.getvalue())
        self.assertNotIn("Startup verified", self.out.getvalue())
        m.sub.assert_not_called()

    def test_boot_repair_verifies_real_change_and_respects_stopped_role(self):
        self.node()
        on = {"r443-xray"}
        self.mock(m.system, "enabled", side_effect=on.__contains__)
        m.sub.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "verify startup"):
            m.lifecycle.report(repair=True)
        m.sub.side_effect = lambda args: on.add(args[2].removesuffix(".service"))
        m.lifecycle.report(repair=True)
        self.assertEqual(on, set(m.units))
        (m.root / ".stopped").touch()
        on.clear()
        self.assertEqual(m.lifecycle.wanted(), [])
        m.lifecycle.report(repair=True)
        self.assertFalse(on)
        m.relay.mkdir()
        (m.relay / "active").touch()
        self.assertEqual(m.lifecycle.wanted(), ["r4-relay"])

    def test_foreign_unit_never_receives_a_startup_link(self):
        self.node()
        self.mock(m.system, "enabled", return_value=False)
        m.system.path("r443-xray").write_text("ExecStart=/opt/other")
        with self.assertRaisesRegex(RuntimeError, "Cannot verify"):
            m.lifecycle.report(repair=True)
        m.sub.assert_not_called()

    def test_runtime_only_systemd_state_is_not_persistent(self):
        m.sp.run.side_effect = None
        for status in ("static", "enabled-runtime", "enabled", "disabled", "masked"):
            m.sp.run.return_value = SimpleNamespace(returncode=0, stdout=status + "\n")
            self.assertEqual(m.system.enabled("r443-sub.path"), status == "enabled")
            self.assertEqual(m.sp.run.call_args.args[0][-1], "r443-sub.path")

    def test_managed_and_detached_folders_are_purged_external_files_survive(self):
        folder = self.site()
        other = self.base / "private-file"
        other.write_text("do not remove")
        (folder / "data").write_text("site content")
        (folder / "outside").symlink_to(other)
        m.projects.save([], False)
        self.assertEqual(list(m.projects.purge_folders()), [folder])
        m.projects.remove()
        self.assertFalse(folder.exists())
        self.assertEqual(other.read_text(), "do not remove")

    def test_marker_alone_cannot_adopt_an_unmanaged_directory(self):
        home = m.projects.home
        folder = home / "data"
        folder.mkdir(parents=True)
        (folder / ".r4-static").write_text("managed static website\n")
        item = dict(kind="static", value="data", domain="example.test", enabled=True)
        with self.assertRaises(RuntimeError), m.projects.webroot(item):
            self.fail("Unexpectedly accepted an unmanaged directory")
        self.assertFalse((folder / "index.html").exists())

    def test_recreation_registers_the_new_inode_and_preserves_moved_content(self):
        folder = self.site()
        moved = self.base / "saved"
        folder.rename(moved)
        current = m.projects.load()
        item = current["projects"][0]
        with m.projects.webroot(item):
            m.projects.save([item], False)
        self.assertEqual(m.projects.load()["folders"][folder.name], folder.stat().st_ino)
        m.projects.remove()
        self.assertFalse(folder.exists())
        self.assertTrue((moved / "index.html").exists())

    def test_replaced_folder_never_purged_even_with_a_copied_marker(self):
        folder = self.site()
        folder.rename(self.base / "moved")
        folder.mkdir()
        (folder / ".r4-static").write_text("managed static website\n")
        (folder / "user").touch()
        with self.assertRaises(RuntimeError):
            m.projects.purge_folders()
        self.assertTrue((folder / "user").is_file())

    def test_login_directory_is_not_eligible_for_project_removal(self):
        folder = self.site()
        self.mock(m.pwd, "getpwall", return_value=[SimpleNamespace(pw_dir=str(folder))])
        with self.assertRaisesRegex(RuntimeError, "login directory"):
            m.projects.purge_folders()
        self.assertTrue((folder / "index.html").exists())

    def test_mount_inside_site_blocks_removal(self):
        folder = self.site()
        self.mock(m.lifecycle, "check_mounts", side_effect=RuntimeError("mounted"))
        with self.assertRaisesRegex(RuntimeError, "mounted"):
            m.projects.remove()
        self.assertTrue((folder / "index.html").exists())

    def test_cache_cleanup_is_narrow_and_does_not_follow_links(self):
        target = self.base / "r443"
        cache = self.base / "__pycache__"
        cache.mkdir()
        for f in ("r443cpython-313.pyc", "r443.cpython-314.opt-2.pyc", "r443-helper.pyc", "other.pyc"):
            (cache / f).touch()
        (cache / "r443cpython-312.pyc").symlink_to(cache / "other.pyc")
        m.lifecycle.remove_bytecode(target)
        self.assertEqual({p.name for p in cache.iterdir()}, {"r443-helper.pyc", "other.pyc", "r443cpython-312.pyc"})

    def test_boot_link_cleanup_protects_unrelated_targets(self):
        self.node()
        name = "r443-web"
        target = m.system.path(name)
        folder = target.parent / "multi-user.target.wants"
        folder.mkdir()
        link = folder / target.name
        target.unlink()
        link.symlink_to(target.with_name("other.service"))
        m.lifecycle.remove_startup_links([name])
        self.assertTrue(link.is_symlink())
        link.unlink()
        link.symlink_to(target)
        m.lifecycle.remove_startup_links([name])
        self.assertFalse(link.is_symlink())

    def test_unrecognized_data_format_prevents_writes(self):
        m.root.mkdir()
        (m.root / "managed").write_text("foreign")
        with self.assertRaisesRegex(RuntimeError, "verified R4 v2"):
            m.main(["uninstall"])
        m.sub.assert_not_called()
        self.assertTrue(m.root.is_dir())

    def test_leftover_prevents_false_success(self):
        file = self.base / "left"
        file.touch()
        with self.assertRaisesRegex(RuntimeError, "Removal incomplete"):
            m.lifecycle.audit_removal([file], [], [])
