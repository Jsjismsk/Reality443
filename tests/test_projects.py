"""Caddy project lifecycle with a temporary /home, registry and service manager."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m


def project(domain="lab.example.org", value="site-files", kind="static", enabled=True):
    return {"kind": kind, "domain": domain, "value": value, "enabled": enabled}


class Projects(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.sites = m.projects
        self.mock(m.projects, "home", self.base / "home")
        for k in ("root", "guard", "relay"):
            self.mock(m, k, self.base / k)
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m, "language", "en")
        self.mock(m.system, "path", side_effect=lambda n: self.base / (n + ".service"))
        self.mock(m.system, "exists", side_effect=lambda n: m.system.path(n).exists())
        self.mock(m.system, "reload")
        self.mock(m.system, "restore_labels")
        self.mock(m.system, "enabled", side_effect=lambda n: n in self.boot)
        self.mock(m, "sub", side_effect=self.command)
        self.mock(m, "rc", side_effect=self.service)
        self.mock(m, "setupuser")
        self.mock(m, "remove_user")
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m, "check_port")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "check_dns", return_value=["192.0.2.1"])
        self.mock(m, "fetch_caddy", side_effect=lambda d: (d / "caddy").touch())
        self.mock(m, "prepare_caddy", side_effect=self.prepare)
        self.mock(m, "sync_firewall")
        self.mock(m, "page")
        self.mock(m, "verify_feed")
        self.mock(m.shutil, "chown")
        self.mock(m.os, "chown")
        self.mock(m.grp, "getgrnam", return_value=type("MockGroup", (), {"gr_gid": os.getgid()}))
        self.mock(m.projects, "reload", side_effect=self.reload)
        self.mock(m.projects, "check_live")
        self.mock(m.projects, "verify")
        self.mock(m.sp, "run", side_effect=AssertionError("External process"))
        self.running, self.boot = set(), set()

    def command(self, args):
        if args[0] in ("groupadd", "useradd", "userdel", "groupdel"):
            return ""
        if args[:2] in (["systemctl", "enable"], ["systemctl", "disable"]):
            name = args[-1].removesuffix(".service")
            (self.boot.add if args[1] == "enable" else self.boot.discard)(name)
            return ""
        raise AssertionError("Unexpected system command")

    def service(self, name, action, quiet=True):
        if action == "status":
            return 0 if name in self.running else 3
        if action == "stop":
            self.running.discard(name)
        elif action == "start":
            self.running.add(name)
        else:
            self.fail("Unexpected service action")
        return 0

    def prepare(self, d, executable):
        path = d / "Caddyfile"
        value = self.sites.routes(path.read_text())
        path.write_text(value)
        (d / "caddy.json").write_text(json.dumps(value))

    def reload(self, standalone):
        self.running.add("r4-sites" if standalone else "r443-web")

    def run_menu(self, *answers):
        with patch.object(m, "ask", side_effect=answers) as prompt:
            m.action("misc")
            self.assertEqual(len(answers), prompt.call_count)

    def add(self):
        self.run_menu("1", "1", "lab.example.org", "site-files")
        return self.sites.home / "site-files"

    def web_node(self):
        m.root.mkdir()
        (m.root / "domain").write_text("node.example.org")
        (m.root / "Caddyfile").write_text("site:8443 {\n    bind 127.0.0.1\n}\n")
        (m.root / "caddy.json").write_text("{}")
        (m.root / "caddy").touch()
        m.system.path("r443-web").write_text("# Managed by Reality443\n" + str(m.root / "caddy"))
        self.running.add("r443-web")
        self.boot.add("r443-web")

    def test_standalone_site_firewall_and_lifecycle(self):
        self.assertIn("M", m.main_choices()[0])
        home = self.add()
        self.assertIn("Example", (home / "index.html").read_text())
        self.assertIn("Page not found", (home / "404.html").read_text())
        self.assertEqual(home.stat().st_mode & 0o777, 0o755)
        self.assertEqual((home / "index.html").stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.sites.registry.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.running, {"r4-sites"})
        self.assertEqual(self.boot, self.running)
        self.assertIn("tcp dport { 22, 80, 443 }", m.desired_rules({22}))
        text = (self.sites.base / "Caddyfile").read_text()
        self.assertIn('root * "' + str(home) + '"', text)
        self.assertIn("handle_errors 404", text)
        self.assertIn("rewrite * /404.html", text)
        self.run_menu("1", "3", "1", "1")
        self.assertFalse(self.running or self.boot)
        self.assertIn("tcp dport { 22 }", m.desired_rules({22}))
        self.run_menu("1", "3", "1", "1")
        self.assertTrue(self.running and self.boot)
        self.run_menu("1", "4", "1", "0")
        self.assertTrue(self.sites.active())
        (home / "index.html").write_text("personal")
        self.run_menu("1", "4", "1", "1")
        self.assertFalse(self.sites.active())
        self.assertEqual((home / "index.html").read_text(), "personal")
        self.add()
        self.assertEqual((home / "index.html").read_text(), "personal")
        self.sites.remove()
        self.assertFalse(home.exists())
        self.assertFalse(self.sites.base.exists())

    def test_reverse_proxy_edit_and_saved_endpoint(self):
        self.run_menu("2", "1", "app.example.org", "8000")
        self.assertIn("reverse_proxy http://127.0.0.1:8000", (self.sites.base / "Caddyfile").read_text())
        self.assertNotIn("8000", m.desired_rules({22}))
        self.run_menu("2", "2", "1", "", "https://app.internal.example:9443")
        self.assertEqual(self.sites.active()[0]["value"], "https://app.internal.example:9443")
        self.run_menu("2", "2", "1", "new.example.org", "")
        text = (self.sites.base / "Caddyfile").read_text()
        self.assertIn("https://new.example.org", text)
        self.assertNotIn("https://app.example.org", text)
        self.assertEqual(text.count("reverse_proxy "), 1)
        self.assertFalse(self.sites.home.exists())

    def test_uninstall_removes_detached_roots_without_following_links(self):
        path = self.add()
        other = self.sites.home / "unrelated"
        other.mkdir()
        original = other / "unrelated.txt"
        original.write_text("untouched")
        (path / "external-link").symlink_to(other, target_is_directory=True)
        (path / "uploaded").write_text("custom data")
        self.run_menu("1", "4", "1", "1")
        self.assertEqual(self.sites.purge_folders(), [path])
        self.assertFalse(self.sites.active())
        self.sites.remove()
        self.assertEqual(original.read_text(), "untouched")
        self.assertFalse(path.exists() or self.sites.base.exists())

    def test_recreated_or_forged_website_folders_are_never_removed(self):
        path = self.add()
        original = path.with_name("moved")
        path.rename(original)
        path.mkdir()
        marker = path / ".r4-static"
        marker.write_bytes((original / ".r4-static").read_bytes())
        marker.chmod(0o600)
        (path / "unrelated").write_text("keep")
        with self.assertRaises(RuntimeError):
            self.sites.remove()
        self.assertTrue((path / "unrelated").exists())
        self.assertTrue((original / "index.html").exists())
        self.assertTrue(self.sites.base.exists())

    def test_uninstall_stops_before_traversing_a_mount(self):
        folder = self.add()
        mountinfo = self.base / "mounts"
        mountinfo.write_text("10 9 8:1 / " + str(folder.resolve() / "mount") + " rw - ext4 /dev/a rw\n")
        with patch.object(m, "MOUNTINFO", mountinfo), self.assertRaisesRegex(RuntimeError, "Unmount"):
            self.sites.remove()
        self.assertIn("r4-sites", self.running)
        self.assertTrue(folder.is_dir())

    def test_shared_real_listener_reuses_caddy_without_replacing_website(self):
        self.web_node()
        home = self.add()
        self.run_menu("2", "1", "app.example.org", "127.0.0.1:7001")
        m.fetch_caddy.assert_not_called()
        m.setupuser.assert_not_called()
        self.assertFalse(self.sites.standalone())
        self.assertEqual(self.running, {"r443-web"})
        config = (m.root / "Caddyfile").read_text()
        self.assertIn("https://app.example.org:8443", config)
        self.assertIn("https://lab.example.org:8443", config)
        self.assertEqual(config.count("bind 127.0.0.1"), 3)
        self.assertTrue(home.is_dir())
        self.assertEqual(self.sites.routes(config), config)

    def test_rejects_duplicate_hosts_and_conflicting_projects(self):
        self.web_node()
        self.add()
        for address in ["LAB.EXAMPLE.ORG.", "node.example.org"]:
            with self.assertRaises(RuntimeError):
                self.run_menu("2", "1", address, "7070")
        with self.assertRaises(RuntimeError):
            self.run_menu("1", "1", "new.example.org", "site-files")
        with self.assertRaises(RuntimeError):
            self.sites.guard_names(["lab.example.org"])
        with self.assertRaises(RuntimeError):
            self.sites.validate([project(kind="proxy", value="https://lab.example.org:443")])

    def test_strict_folders_and_existing_unowned_data(self):
        self.sites.home.mkdir()
        for name in (".", "..", ".ssh", "../outside", "/tmp/demo", "a/b", "x #", "a\nb", "a;b", "a{b}"):
            with self.assertRaises(RuntimeError):
                self.sites.folder(name)
        self.assertEqual(self.sites.folder("静态站-01").parent, self.sites.home)
        outside = self.base / "other"
        outside.mkdir()
        (outside / "index.html").write_text("unrelated")
        (self.sites.home / "link").symlink_to(outside, target_is_directory=True)
        (self.sites.home / "occupied").mkdir()
        for name in ("link", "occupied"):
            with self.assertRaises(RuntimeError):
                self.run_menu("1", "1", "new.example.org", name)
        self.assertEqual((outside / "index.html").read_text(), "unrelated")
        self.assertFalse(self.sites.registry.exists())

    def test_upstream_parser_prevents_directives_and_unsafe_destinations(self):
        self.assertEqual(self.sites.upstream("3000"), "http://127.0.0.1:3000")
        self.assertEqual(self.sites.upstream("http://localhost:3128/"), "http://127.0.0.1:3128")
        self.assertEqual(self.sites.upstream("https://[2001:db8::1]:7889"), "https://[2001:db8::1]:7889")
        for spec in ("0", "65536", "443", "8443", "2019", "18443", "localhost:80",
                     "https://example.org/admin", "http://a:x@example.org", "http://user@example.org",
                     "http://test.example/#x", "test.example?q=test", "0.0.0.0:9000", "http://[::]:8000",
                     "https://169.254.169.254", "ftp://site.example.org", "127.0.0.1:9000\nrespond ok"):
            with self.subTest(target=spec), self.assertRaises(RuntimeError):
                self.sites.upstream(spec)

    def test_failed_validation_rolls_back_registry_and_folder(self):
        home = self.add()
        original = [(p, p.read_bytes()) for p in (self.sites.registry, self.sites.base / "Caddyfile",
                                                  self.sites.base / "caddy.json", home / "index.html")]
        for bad in ["prepare", "verify"]:
            fn = m.prepare_caddy if bad == "prepare" else self.sites.verify
            with patch.object(fn, "side_effect", RuntimeError("simulated")):
                with self.assertRaisesRegex(RuntimeError, "simulated"):
                    self.run_menu("1", "2", "1", "new.elsewhere.org")
            for p, content in original:
                self.assertEqual(p.read_bytes(), content)
            self.assertIn("r4-sites", self.running)
        self.sites.verify.side_effect = RuntimeError("simulated")
        with self.assertRaises(RuntimeError):
            self.run_menu("1", "1", "new.elsewhere.org", "more")
        self.assertFalse((self.sites.home / "more").exists())

    def test_handoff_reverts_when_new_node_fails(self):
        self.add()
        with self.assertRaisesRegex(RuntimeError, "simulated"):
            with self.sites.handoff(True):
                self.assertFalse(self.boot or self.running or self.sites.standalone())
                raise RuntimeError("simulated")
        self.assertTrue(self.sites.standalone())
        self.assertEqual(self.running, {"r4-sites"})
        self.assertEqual(self.boot, self.running)

    def test_project_change_cannot_race_a_new_configuration(self):
        stale = self.sites.load()
        self.add()
        with self.assertRaisesRegex(RuntimeError, "Projects changed"):
            self.sites.apply(stale, [])
        self.assertEqual(len(self.sites.active()), 1)
