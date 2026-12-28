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
        self.mock(m, "guard_unit", self.d / "r4-guard")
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
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m, "ss_binary_ok", return_value=True)  # No release downloads in unit fixtures.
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
        self.real_sync = m.sync_firewall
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

    def command(self, args, stdin=None):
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

    def menu(self, *answers):
        with patch.object(m, "locked", side_effect=contextlib.nullcontext), \
                patch.object(m, "ask", side_effect=answers) as prompt:
            m.protocol_menu()
            self.assertEqual(prompt.call_count, len(answers))

    def legacy_vision_node(self, web):
        def build(d, domain, xray, *args, **kwargs):
            modes = ["enc", "xhttp-x25519", "xhttp-mlkem", "x25519", "xhttp"] if web else ["enc"]
            items = []
            for i, mode in enumerate(modes):
                c, ib = m.make_pair(domain, xray, mode, port=443 if mode == "xhttp" else 31000+i,
                                    relay_host="edge.example.org", relay_port=32000+i,
                                    exit_ss="ss://aes-128-gcm:fixture@exit.example.org:40000")
                if mode in ("enc", "xhttp-x25519", "xhttp-mlkem"):
                    c.pop("flow")
                    ib["settings"]["clients"][0].pop("flow")
                items.append((c, ib))
            m.render(d, domain, xray, items, web=web)

        with patch.object(m, "generate", side_effect=build), \
                patch.object(m, "reality_keys", return_value=("a"*43, "b"*43, "0123456789abcdef")), \
                patch.object(m, "enc_pair", side_effect=lambda _, k: (
                    "test", "mlkem768x25519plus." + "a"*(1500 if k.endswith("mlkem") else 50))):
            self.setup_node(web)
        self.mock(m, "enc_pair", side_effect=AssertionError("unexpected key change"))
        self.mock(m, "reality_keys", side_effect=AssertionError("unexpected key change"))
        if web:
            m.promote(self.d)
            m.add_peer(self.d, "socks5://a:b@peer.example.org:2222")

    def test_refresh_upgrades_only_supported_local_flows_and_preserves_identity(self):
        self.legacy_vision_node(True)
        before = m.pairs(self.d)
        links = m.local_links(self.d)
        feed, peers = m.feed(self.d), m.peers_of(self.d)
        self.assertNotIn("flow=", links[1])
        self.assertEqual(feed.read_text().count("flow: xtls-rprx-vision"), 1)
        m.action("refresh")
        updated = m.pairs(self.d)
        for c, ib in before[:3]:
            c["flow"] = ib["settings"]["clients"][0]["flow"] = "xtls-rprx-vision"
        self.assertEqual(updated, before)
        self.assertEqual(m.feed(self.d), feed)
        self.assertEqual(m.peers_of(self.d), peers)
        self.assertEqual(feed.read_text().count("flow: xtls-rprx-vision"), 4)
        self.assertEqual(m.local_links(self.d)[3:], links[3:])
        self.assertNotIn("exit.example.org", feed.read_text())
        self.assertEqual((self.d / "client.txt").read_text().splitlines(), m.local_links(self.d))
        m.action("refresh")
        self.assertEqual(m.pairs(self.d), updated)

    def test_refresh_ip_only_vision_does_not_install_a_website(self):
        self.legacy_vision_node(False)
        old = m.client(self.d)
        self.assertNotIn("flow", old)
        m.action("refresh")
        self.assertEqual(m.client(self.d), dict(old, flow="xtls-rprx-vision"))
        self.assertFalse(m.web_enabled())
        m.ensure_certificate.assert_not_called()

    def test_vision_upgrade_rollback_restores_old_flow_and_subscription(self):
        self.legacy_vision_node(True)
        before = self.snapshot()
        m.verify_feed.side_effect = RuntimeError("subscription unavailable")
        with self.assertRaisesRegex(RuntimeError, "subscription unavailable"):
            m.action("refresh")
        self.assertEqual(before, self.snapshot())
        self.assertNotIn("flow", m.client(self.d))

    def test_relay_port_and_listener_can_change_independently(self):
        self.setup_node(True)
        m.promote(self.d)
        token = m.feed(self.d)
        key = m.client(self.d)["password"]
        self.menu("6", "2001:db8::1", "5443")
        self.menu("9", "6443")
        self.menu("6", "front.example.org", "")
        self.assertEqual(m.client(self.d)["port"], 30001)
        m.launch.assert_not_called()
        link = m.local_links(self.d)
        self.assertIn("@front.example.org:6443", link[0])
        self.menu("8", "30003")
        self.assertEqual(m.client(self.d)["port"], 30003)
        self.assertEqual(m.pairs(self.d)[0][1]["port"], 30003)
        self.assertEqual(m.local_links(self.d), link)
        self.menu("6", "-")
        self.assertIn("@node.example.org:30003", m.local_links(self.d)[0])
        self.assertEqual(m.client(self.d)["password"], key)
        self.assertEqual(m.feed(self.d), token)
        self.assertIn("30003", token.read_text())
        self.assertNotIn("front.example.org", token.read_text())

    def test_edit_ss_exit_port_preserves_secrets_and_restores_udp(self):
        self.setup_node(True)
        m.promote(self.d)
        original = m.client(self.d)
        link = m.local_links(self.d)
        self.menu("7", "ss://aes-256-gcm:PaSS%23%3A%40@[2001:db8::1]:8080#node")
        self.menu("7", "8443")
        current = m.client(self.d)
        parsed = m.parse_exit_ss(current["r4-exit-ss"])
        self.assertEqual(parsed["method"], "aes-256-gcm")
        self.assertEqual(parsed["address"], "2001:db8::1")
        self.assertEqual(parsed["port"], 8443)
        self.assertEqual(parsed["password"], "PaSS#:@")
        self.assertEqual(m.local_links(self.d), link)
        self.assertFalse(current["udp"])
        self.assertEqual(m.pairs(self.d)[0][1]["settings"]["network"], "tcp")
        for value in ("2001:db8::1", "PaSS", current["r4-exit-ss"]):
            self.assertNotIn(value, m.feed(self.d).read_text())
        before = self.snapshot()
        with patch.object(m, "check_port", side_effect=RuntimeError("UDP busy")):
            with self.assertRaisesRegex(RuntimeError, "UDP busy"):
                self.menu("7", "-")
        self.assertEqual(self.snapshot(), before)
        self.menu("7", "-")
        self.assertEqual(m.client(self.d), original)
        self.assertEqual(m.pairs(self.d)[0][1]["settings"]["network"], "tcp,udp")

    def test_hy2_hopping_edit_checks_ss_udp_and_listener(self):
        self.setup_node(True)
        self.certificate("node.example.org")
        m.change_protocol("hy2", None, port=32000, hop_range="")
        original = m.clients(self.d)
        for bad_range in ("30000-30099", "32000-32009"):
            with self.assertRaises(RuntimeError):
                m.set_protocol_hops(0, bad_range)
        self.menu("h", "31000-31009")
        self.assertEqual(m.clients(self.d)[0]["ports"], "31000-31009")
        with self.assertRaises(RuntimeError):
            m.set_protocol_port(0, 31009)
        self.menu("H", "-")
        self.assertEqual(m.clients(self.d), original)

    def test_unchanged_listener_and_exit_do_not_restart_services(self):
        self.setup_node(False)
        before = self.snapshot()
        for op, value in (("7", ""), ("8", ""), ("8", "30001")):
            self.menu(op, value)
        with self.assertRaisesRegex(RuntimeError, "option 6"):
            self.menu("9")
        with self.assertRaisesRegex(RuntimeError, "own listener"):
            m.set_protocol_exit(0, "ss://aes-128-gcm:x@192.0.2.1:30001")
        self.assertEqual(self.snapshot(), before)
        m.launch.assert_not_called()

    def test_edit_rolls_back_service_and_subscription_on_failed_check(self):
        self.setup_node(True)
        m.promote(self.d)
        before = self.snapshot()
        m.verify_feed.side_effect = RuntimeError("feed unreachable")
        with self.assertRaisesRegex(RuntimeError, "feed unreachable"):
            m.set_protocol_port(0, 31415)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.running, set(m.units))
        self.assertEqual(self.enabled, set(m.units))

    def test_protected_port_replaces_manual_rule_only_on_success(self):
        self.setup_node(True)
        m.promote(self.d)
        m.security_dir()
        m.edit_manual_ports({("TCP", 31001), ("UDP", 32001)})
        (m.guard / "enabled").write_text("1")
        m.guard_unit.write_text(m.GUARD_INIT)
        m.sync_firewall.side_effect = self.real_sync
        before = self.snapshot()
        m.verify_feed.side_effect = RuntimeError("feed failed")
        with self.assertRaisesRegex(RuntimeError, "feed failed"):
            m.change_protocol("socks5", None, port=31001, source="192.0.2.7")
        self.assertEqual(before, self.snapshot())
        self.assertIn(("TCP", 31001), m.manual_ports())
        m.verify_feed.side_effect = None
        m.change_protocol("socks5", None, port=31001, source="192.0.2.7")
        self.assertEqual(m.manual_ports(), {("UDP", 32001)})
        active = m.nft_apply.call_args.args[0]
        self.assertIn("ip saddr 192.0.2.7/32 tcp dport 31001 accept", active)
        self.assertEqual(active.count("31001"), 1)
        m.change_protocol(None, 0)
        final = m.nft_apply.call_args.args[0]
        self.assertNotIn("31001", final)
        self.assertIn("32001", final)

    def test_invalid_firewall_is_caught_before_any_service_stops(self):
        self.setup_node(False)
        m.security_dir()
        (m.guard / "enabled").write_text("1")
        m.guard_unit.write_text(m.GUARD_INIT)
        before = self.snapshot()

        def reject(args, stdin=None):
            if args[:2] == ["nft", "-c"]:
                raise RuntimeError("nft check failed")
            return self.command(args, stdin)

        m.sub.side_effect = reject
        with self.assertRaisesRegex(RuntimeError, "nft check failed"):
            m.set_protocol_port(0, 31001)
        self.assertEqual(before, self.snapshot())
        self.assertFalse(any(call.args[1] == "stop" for call in m.rc.call_args_list))

    def test_ip_to_hy2_permits_acme_before_xray_preflight(self):
        self.setup_node(False)
        m.guard.mkdir()
        (m.guard / "enabled").write_text("1")
        (m.guard / "managed").write_text("r4")
        m.guard_unit.write_text(m.GUARD_INIT)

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
        (m.guard / "enabled").write_text("1")
        (m.guard / "managed").write_text("r4")
        m.guard_unit.write_text(m.GUARD_INIT)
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
