"""Exercise domain and protocol changes with isolated service and certificate state."""

import contextlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import manager as m


class Transitions(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.d = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.running = set()
        self.enabled = set()
        self.mock(m, "root", self.d)
        self.mock(m, "language", "en")
        self.mock(m, "guard", self.d / "guard")
        self.mock(m, "relay", self.d / "relay")
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.system, "path", side_effect=lambda u: self.d / (u + ".service"))
        self.mock(m.system, "exists", side_effect=lambda u: m.system.path(u).exists())
        self.mock(m.system, "enabled", side_effect=self.enabled.__contains__)
        self.mock(m.system, "boot", side_effect=lambda u, b: ["boot", u, b])
        self.mock(m.system, "reload")
        self.mock(m.system, "restore_labels")
        self.mock(m, "XRAY_UNIT", m.system.path("r443-xray"))
        self.mock(m, "XRAY_LOG", self.d / "r443-xray.log")
        self.mock(m, "netunit", m.system.path("r443-cake"))
        self.mock(m, "rc", side_effect=self.service)
        self.mock(m, "sub", side_effect=self.command)
        self.mock(m, "bind_address", return_value="0.0.0.0")
        self.mock(m, "check_port")
        self.mock(m, "check_dns", return_value=["192.0.2.1"])
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.shutil, "chown")
        self.mock(m.os, "chown")
        self.mock(m, "fetch_caddy", side_effect=lambda d: (d / "caddy").touch())
        self.mock(
            m, "prepare_caddy",
            side_effect=lambda d, b: (d / "caddy.json").write_text("{}"),
        )
        self.mock(m, "ensure_certificate", side_effect=self.certificate)
        self.mock(m, "launch", side_effect=self.launch)
        self.mock(m, "ssh_ports", return_value={2222})
        for fn in (
            "summary", "warn", "ok", "nft_apply", "sync_firewall",
            "sync_hy2_hop", "verify_feed", "ensure_sub_watcher",
        ):
            self.mock(m, fn)

    def service(self, unit, action, quiet=True):
        if action == "status":
            return 0 if unit in self.running else 3
        if action == "stop":
            self.running.discard(unit)
        elif action == "start":
            self.assertTrue(m.system.exists(unit))
            self.running.add(unit)
        else:
            self.fail("Unexpected service action")
        return 0

    def command(self, args):
        if args[0] == "boot":
            _, unit, enabled = args
            (self.enabled.add if enabled else self.enabled.discard)(unit)
        return ""

    def launch(self):
        for unit in m.node_units():
            self.assertTrue(m.system.exists(unit))
            self.running.add(unit)
            self.enabled.add(unit)

    def fail_after_launch(self):
        self.launch()
        raise RuntimeError("health check failed")

    def certificate(self, domain):
        base = self.d / "state/data/caddy/certificates" / m.LE_ISSUER / domain
        base.mkdir(parents=True, exist_ok=True)
        for ext in (".crt", ".key", ".json"):
            (base / (domain + ext)).touch()

    def setup_node(self, web):
        address = "node.example.org" if web else "192.0.2.1"
        m.generate(self.d, address, "xray", "ss2022", 30001, web=web)
        m.XRAY_LOG.touch()
        for u in m.node_units():
            m.system.path(u).write_text(
                m.unit(u, "caddy" if u == "r443-web" else "xray", "run", "r443web")
            )
        m.netunit.write_text(m.cake_unit(web))
        if web:
            (self.d / "caddy.json").write_text('{"version": "old"}')
            (self.d / "www/index.html").write_text("personal site")
            (self.d / "caddy").touch()
        self.launch()

    def snapshot(self):
        return {
            p.relative_to(self.d): (p.read_bytes(), p.stat().st_mode & 0o777)
            for p in self.d.rglob("*")
            if p.is_file() and "state" not in p.relative_to(self.d).parts
        }

    def test_ip_to_hy2_permits_acme_before_xray_preflight(self):
        self.setup_node(False)
        m.guard.mkdir()
        (m.guard / "enabled").touch()

        def issue(domain):
            rules = m.nft_apply.call_args.args[0]
            self.assertIn("tcp dport { 80, 2222, 30001 }", rules)
            self.certificate(domain)

        m.ensure_certificate.side_effect = issue
        m.change_protocol("hy2", None, port=30002, hop_range="", new_domain="new.example.org")
        self.assertEqual(m.modes(self.d), ["hy2", "ss2022"])
        self.assertEqual(m.netunit.read_text(), m.cake_unit(True))
        self.assertEqual(self.running, set(m.units))
        self.assertEqual(self.enabled, set(m.units))
        m.sync_firewall.assert_called_once()

    def test_first_hy2_issues_before_validation_with_existing_dns_name(self):
        self.setup_node(False)
        (self.d / "domain").write_text("node.example.org")
        m.change_protocol("hy2", 0, port=30002, hop_range="")
        m.ensure_certificate.assert_called_once_with("node.example.org")
        self.assertTrue(m.web_enabled())

    def test_failed_partial_write_needs_no_additional_disk_allocation(self):
        self.setup_node(True)
        before = self.snapshot()
        atomic = m.atomic

        def no_space(path, *args):
            if path.name == "client.txt":
                return atomic(path, *args)
            raise OSError("disk full")

        self.mock(m, "atomic", side_effect=no_space)
        with self.assertRaisesRegex(OSError, "disk full"):
            m.change_protocol("socks5", 0, port=30002)
        self.assertEqual(self.snapshot(), before)
        m.launch.assert_not_called()
        self.assertEqual(self.running, set(m.units))

    def test_acme_failure_preserves_live_ip_only_service_and_orders(self):
        self.setup_node(False)
        m.guard.mkdir()
        (m.guard / "enabled").touch()
        before = self.snapshot()

        def fail(domain):
            (self.d / "state/order.json").touch()
            raise RuntimeError("pending")

        m.ensure_certificate.side_effect = fail
        with self.assertRaisesRegex(RuntimeError, "pending"):
            m.change_protocol(None, None, new_domain="new.example.org", force_web=True)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue((self.d / "state/order.json").exists())
        self.assertEqual(self.running, {"r443-xray"})
        self.assertFalse(any(call.args[1] == "stop" for call in m.rc.call_args_list))
        m.sync_firewall.assert_called_once()

    def test_failed_promotion_cleans_web_service_and_preserves_boot_policy(self):
        self.setup_node(False)
        self.enabled.clear()
        before = self.snapshot()
        m.launch.side_effect = self.fail_after_launch
        with self.assertRaisesRegex(RuntimeError, "health check failed"):
            m.change_protocol(None, None, new_domain="new.example.org", force_web=True)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.d / "www").exists())
        self.assertFalse((self.d / "subscriptions").exists())
        self.assertEqual(self.running, {"r443-xray"})
        self.assertFalse(self.enabled)
        m.launch.assert_called_once()

    def test_removed_web_service_is_restored_after_failure(self):
        m.system.systemd = False
        self.setup_node(True)
        before = self.snapshot()
        m.launch.side_effect = self.fail_after_launch
        with self.assertRaisesRegex(RuntimeError, "health check failed"):
            m.change_protocol("socks5", 0, port=30002)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.running, set(m.units))
        self.assertEqual(self.enabled, set(m.units))
        m.launch.assert_called_once()

    def test_refresh_preserves_site_and_client_credentials(self):
        self.setup_node(True)
        before = m.local_links(self.d)
        m.change_protocol(None, None, force_web=True)
        self.assertEqual(m.local_links(self.d), before)
        self.assertEqual((self.d / "www/index.html").read_text(), "personal site")
        self.assertEqual((self.d / "caddy.json").read_text(), "{}")
        m.ensure_certificate.assert_not_called()

    def test_publish_failure_restores_feed_without_republishing(self):
        self.setup_node(True)
        m.promote(self.d)
        before = self.snapshot()

        def fail(d, peers):
            m.primary_file(d).write_bytes(b"broken")
            m.peers_file(d).write_bytes(b"broken")
            raise RuntimeError("bad override")

        self.mock(m, "publish", side_effect=fail)
        with self.assertRaisesRegex(RuntimeError, "bad override"):
            m.change_protocol("socks5", 0, port=30002)
        self.assertEqual(self.snapshot(), before)
        m.publish.assert_called_once()
        m.sync_hy2_hop.assert_called()

    def test_ip_only_never_stops_unrelated_web_unit(self):
        self.setup_node(False)
        foreign = m.system.path("r443-web")
        foreign.write_text("unrelated")
        self.running.add("r443-web")
        m.change_protocol("socks5", 0, port=30002)
        with self.assertRaisesRegex(RuntimeError, "Service already exists"):
            m.change_protocol(None, None, new_domain="new.example.org", force_web=True)
        self.assertEqual(foreign.read_text(), "unrelated")
        self.assertFalse(any(call.args[0] == "r443-web" for call in m.rc.call_args_list))

    def test_retarget_preserves_user_name_matching_domain_prefix(self):
        self.setup_node(True)
        pair = m.pairs(self.d)[0]
        name = "node.example.org · custom"
        pair[0]["name"] = name
        m.retarget([pair], "node.example.org", "new.example.org")
        self.assertEqual(pair[0]["name"], name)
        self.assertEqual(pair[0]["server"], "new.example.org")
