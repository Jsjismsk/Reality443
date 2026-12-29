"""Protect only the main static route, with synthetic IPs and mocked services."""

import contextlib
import copy
import hashlib
import io
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import patch

from src import manager as m
from src import siteguard as sg
from src import siteguard_action as action


class SiteProtection(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for key in ("root", "guard", "relay"):
            self.mock(m, key, self.temp / key)
        m.root.mkdir()
        (m.root / "domain").write_text("site.example.org")
        (m.root / "Caddyfile").touch()
        self.mock(m, "language", "en")
        self.mock(m, "jail", self.temp / "jail.d/zz-r4.local")
        for path in m.shield.jail_paths:
            path.parent.mkdir(exist_ok=True)
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.system, "path", side_effect=lambda n: self.temp / (n + ".service"))
        self.mock(m.system, "exists", side_effect=lambda n: n == "fail2ban" or m.system.path(n).is_file())
        self.mock(m.system, "enabled", side_effect=lambda n: n in self.boot)
        self.mock(m.system, "reload")
        self.mock(m.shutil, "chown")
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.os, "fchown")
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m, "change_protocol")
        self.mock(m, "sync_firewall")
        self.mock(m, "bundled_file", side_effect=self.materialize)
        self.mock(m.shield, "binary", return_value=("fake", hashlib.sha256(b"test").hexdigest()))
        self.mock(m.shield, "start", side_effect=self.start)
        self.mock(m, "rc", side_effect=self.rc)
        self.mock(m, "sub", side_effect=self.command)
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected external program"))
        self.mock(m, "banned_ips", return_value=[])
        self.mock(m, "_ban_state", return_value=None)
        self.mock(action, "GUARD", m.guard)
        self.mock(action, "DENIED", m.shield.base / "denied")
        self.running, self.boot = set(), set()
        self.entries = copy.deepcopy(sg.SITEGUARD_DEFAULTS)
        self.fail_at = None
        self.commands = []

    @staticmethod
    def materialize(name, digest, dest):
        dest.write_bytes(b"test")

    def start(self):
        self.running.add(sg.SITEGUARD_UNIT)

    def rc(self, name, do, quiet=True):
        if do == "status":
            return 0 if name in self.running else 3
        if do == "stop":
            self.running.discard(name)
        elif do == "start":
            self.running.add(name)
        else:
            self.fail(do)
        return 0

    def command(self, args, stdin=None):
        self.commands.append((args, stdin))
        if self.fail_at == args:
            self.fail_at = None
            raise RuntimeError("simulated failure")
        if args[0] == "systemctl":
            self.assertIn(args[1], ("enable", "disable"))
            (self.boot.add if args[1] == "enable" else self.boot.discard)(args[2].removesuffix(".service"))
        elif args[0] not in ("fail2ban-client", "nft", "xray"):
            raise AssertionError(str(args))
        return ""

    def snapshot(self):
        return {p.relative_to(self.temp): p.read_bytes() for p in self.temp.rglob("*") if p.is_file()}

    def test_web_limits_work_independently_of_ssh_and_firewall(self):
        m.shield.reconfigure(self.entries)
        cfg = m.shield.checked()
        self.assertFalse(cfg["linked"] or cfg["network"])
        self.assertEqual(self.boot, {sg.SITEGUARD_UNIT})
        self.assertEqual(self.running, self.boot)
        self.assertTrue(all(not f.exists() for f in m.shield.jail_paths))
        self.assertFalse(m.jail.exists())
        m.change_protocol.assert_called_once_with(None, None, force_web=True)
        m.shield.reconfigure(None)
        self.assertFalse(self.running or self.boot)
        self.assertFalse(m.shield.base.exists())
        self.assertFalse(m.shield.unit.exists())

    def test_sustained_decision_in_guard_linked_to_separate_fail2ban_jail(self):
        self.running.add("fail2ban")
        m._ban_state.return_value = dict(allowlist=["192.0.2.10"])
        m.jail.write_text("unrelated SSH configuration")
        m.shield.reconfigure(dict(self.entries, allow=["2001:db8::/64"]))
        cfg = m.shield.checked()
        self.assertTrue(cfg["linked"])
        self.assertEqual(cfg["trusted"], ["192.0.2.10", "2001:db8::/64"])
        j, filt, act = [p.read_text() for p in m.shield.jail_paths]
        self.assertIn("[r4-website]", j)
        self.assertIn("bantime = 1800", j)
        self.assertIn("maxretry = 1", j)
        self.assertIn("findtime = 40", j)
        self.assertIn("2001:db8::/64", j)
        self.assertIn("sustained <ADDR>$", filt)
        self.assertNotIn("url", filt.lower())
        self.assertIn(" ban <ip> 1800", act)
        self.assertNotIn("sshd", j)
        self.assertFalse(cfg["network"])
        self.assertEqual(m.jail.read_text(), "unrelated SSH configuration")
        self.assertEqual((m.shield.base / "policy.json").stat().st_mode & 0o777, 0o640)
        self.assertEqual(m.shield.state.stat().st_mode & 0o777, 0o600)
        m.shield.follow_ssh(False)
        self.assertFalse(m.shield.load()["linked"])
        self.assertNotIn("fail2ban", self.boot)
        self.assertFalse(m.shield.jail_paths[0].exists())

    def test_web_dashboard_inputs_validate_time_and_volume(self):
        with patch.object(m, "ask", side_effect=["5", "10", "0", "4", "20"]):
            config = m.shield.settings(None)
        self.assertEqual(config, dict(self.entries, seconds=5, per_ip=10, total=0, repeats=4, minutes=20))
        for change in ({"seconds": 0}, {"total": 1}, {"per_ip": -1}, {"per_ip": True},
                       {"minutes": 99999}, {"repeats": 1}, {"allow": ["0.0.0.0/0"]}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                m.shield.validate(dict(self.entries, **change))

    def test_only_main_site_handler_is_replaced(self):
        d = self.temp / "sample"
        d.mkdir()
        self.mock(m, "bind_address", return_value="::")
        c, inbound = m.make_pair("site.example.org", "xray", "xhttp", port=443)
        m.render(d, "site.example.org", "xray", [(c, inbound)], build_home=False)
        original = (d / "Caddyfile").read_text()
        m.shield.reconfigure(self.entries)
        guarded = m.shield.route(original)
        self.assertEqual(guarded.count(sg.SITEGUARD_BLOCK), 1)
        self.assertIn("header_up X-R4-Peer {http.request.remote.host}", guarded)
        self.assertIn("header_up -Authorization", guarded)
        self.assertLess(guarded.index("reverse_proxy /transfer/"), guarded.index(sg.SITEGUARD_BLOCK))
        self.assertIn("file_server", guarded.split("respond @private")[0])
        self.assertEqual(m.shield.route(guarded), guarded)
        self.assertEqual(m.shield.route("other project"), "other project")
        m.shield.reconfigure(None)
        self.assertEqual(m.shield.route(guarded), original)

    def test_rejected_install_or_reload_undoes_web_only_changes(self):
        self.running.add("fail2ban")
        m.security_dir()
        before = self.snapshot()
        m.change_protocol.side_effect = RuntimeError("web test failed")
        with self.assertRaisesRegex(RuntimeError, "web test failed"):
            m.shield.reconfigure(self.entries)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.running, {"fail2ban"})
        self.assertFalse(self.boot)
        m.change_protocol.side_effect = None
        m.shield.reconfigure(self.entries)
        saved = self.snapshot()
        self.fail_at = ["fail2ban-client", "-t"]
        with self.assertRaisesRegex(RuntimeError, "simulated failure"):
            m.shield.reconfigure(dict(self.entries, minutes=2))
        self.assertEqual(saved, self.snapshot())
        self.assertIn(sg.SITEGUARD_UNIT, self.running)
        m.sync_firewall.side_effect = [RuntimeError("firewall error"), None]
        with self.assertRaisesRegex(RuntimeError, "firewall error"):
            m.shield.reconfigure(dict(self.entries, network=True))
        self.assertEqual(saved, self.snapshot())
        self.assertIn(sg.SITEGUARD_UNIT, self.boot)
        self.assertIn(sg.SITEGUARD_UNIT, self.running)

    def test_network_opt_in_excludes_ssh_and_restores_only_live_bans(self):
        node = [{"type": "vless", "port": 2083, "tls": True}, {"type": "ss", "port": 33333}]
        self.running.add("fail2ban")
        m.shield.reconfigure(self.entries)
        self.assertNotIn("web4", m.ruleset({22}, node, web=True))
        m.shield.reconfigure(dict(self.entries, network=True))
        data = m.ruleset({22}, node, web=True)
        self.assertIn("ct state new ip saddr @web4 tcp dport { 80, 443, 2083 } drop", data)
        self.assertIn("ct state new ip6 saddr @web6", data)
        self.assertNotIn("443", m.ruleset({443}, node, web=True).split("@web4")[1].splitlines()[0])
        self.assertNotIn("web4", m.ruleset({22}, [], web=False))
        self.assertNotIn("web4", m.ruleset({22}, None, [], web=True))
        self.assertNotIn("33333", data.split("@web4")[1].splitlines()[0])
        self.assertFalse(m.inbound_rows(data, {22})[1])
        denied = m.shield.base / "denied"
        (denied / "192.0.2.7").write_text(str(int(time.time()) + 500))
        (denied / "2001:db8::2").write_text("1")
        (denied / "garbage").write_text("5000000000")
        m.nft_apply(data, m.guard / "input.nft")
        live = self.commands[-1][1]
        self.assertIn(b"192.0.2.7 timeout", live)
        self.assertNotIn(b"2001:db8", live)
        self.assertNotIn(b"garbage", live)
        self.assertNotIn("192.0.2.7", (m.guard / "input.nft").read_text())

    def test_protected_action_and_jail_files_cannot_be_overwritten(self):
        self.running.add("fail2ban")
        first = m.shield.jail_paths[0]
        first.write_text("unrelated")
        with self.assertRaises(RuntimeError):
            m.shield.reconfigure(self.entries)
        self.assertEqual(first.read_text(), "unrelated")
        first.unlink()
        m.shield.reconfigure(self.entries)
        m.shield.action.write_text("manual edit")
        with self.assertRaises(RuntimeError):
            m.shield.reconfigure(None)
        self.assertEqual(m.shield.action.read_text(), "manual edit")

    def test_web_only_whitelist_does_not_mutate_ssh_settings(self):
        self.running.add("fail2ban")
        original = {"allowlist": ["192.0.2.10"]}
        m._ban_state.return_value = original
        m.shield.reconfigure(self.entries)
        m.banned_ips.return_value = [m.ipaddress.ip_address("192.0.2.12")]
        with patch.object(m, "ask", side_effect=["w", "4", "192.0.2.12"]):
            m.security_menu()
        self.assertEqual(original["allowlist"], ["192.0.2.10"])
        self.assertIn("192.0.2.12", m.shield.load()["trusted"])
        self.assertIn((["fail2ban-client", "set", "r4-website", "unbanip", "192.0.2.12"], None), self.commands)

    def test_settings_refuse_an_ip_only_node(self):
        (m.root / "Caddyfile").unlink()
        with self.assertRaisesRegex(RuntimeError, "main website"):
            m.shield.reconfigure(self.entries)
        m.bundled_file.assert_not_called()

    def test_no_state_does_not_claim_a_foreign_action_or_directory(self):
        m.security_dir()
        m.shield.action.write_text("manual action")
        with self.assertRaises(RuntimeError):
            m.shield.uninstall_check()
        with self.assertRaises(RuntimeError):
            m.shield.reconfigure(self.entries)
        self.assertEqual(m.shield.action.read_text(), "manual action")
        m.shield.action.unlink()
        m.shield.base.symlink_to(m.guard, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            m.shield.uninstall_check()
        with self.assertRaises(RuntimeError):
            m.shield.reconfigure(self.entries)
        m.bundled_file.assert_not_called()

    def test_ban_action_preserves_expiry_and_has_no_unrelated_firewall_effect(self):
        self.running.add("fail2ban")
        m.shield.reconfigure(dict(self.entries, network=True, allow=["192.0.2.0/28"]))
        addr = "2001:db8::7"
        marker = action.DENIED / addr
        with patch.object(action, "nft") as nft, patch.object(action.time, "time", return_value=100) as clock:
            action.apply("ban", addr, 120)
            self.assertEqual(marker.read_text(), "220")
            self.assertEqual(marker.stat().st_mode & 0o777, 0o640)
            nft.assert_called_once_with("add", m.ipaddress.ip_address(addr), 120)
            clock.return_value = 145
            action.apply("ban", addr, 600)
            self.assertEqual(marker.read_text(), "220")
            nft.assert_called_with("add", m.ipaddress.ip_address(addr), 75)
            action.apply("unban", addr, 120)
            self.assertFalse(marker.exists())
            nft.assert_called_with("delete", m.ipaddress.ip_address(addr), 0)
            action.apply("ban", "192.0.2.6", 120)
            nft.assert_called_with("delete", m.ipaddress.ip_address("192.0.2.6"), 0)
            self.assertEqual(list(action.DENIED.iterdir()), [])
            nft.reset_mock()
            for local in ("127.0.0.1", "::1", "0.0.0.0", "fe80::1%eth0"):
                action.apply("ban", local, 120)
            nft.assert_not_called()
            for op, ip, ttl in (("bad", addr, 120), ("ban", "invalid", 120), ("ban", addr, 86401)):
                with self.assertRaises(ValueError):
                    action.apply(op, ip, ttl)

    def test_individual_bans_remain_only_on_the_website_by_default(self):
        self.running.add("fail2ban")
        m.shield.reconfigure(self.entries)
        with patch.object(action, "nft") as nft:
            action.apply("ban", "192.0.2.101", 60)
            self.assertTrue((action.DENIED / "192.0.2.101").is_file())
            nft.assert_not_called()
            self.assertEqual(len(m.shield.active_bans(m.shield.load())), 1)

    def test_unavailable_website_does_not_offer_enable_or_change(self):
        with patch.object(m, "choose", side_effect=AssertionError("Unavailable option")):
            (m.root / ".stopped").touch()
            m.shield.menu()
            self.assertIn("Start the node", self.out.getvalue())
            (m.root / ".stopped").unlink()
            (m.root / "Caddyfile").unlink()
            m.shield.menu()
            self.assertIn("main website", self.out.getvalue())
        self.assertFalse(m.shield.enabled())

    def test_network_status_checks_live_rules_for_both_address_families(self):
        self.running.add("fail2ban")
        m.shield.reconfigure(dict(self.entries, network=True))
        (m.guard / "enabled").touch()
        valid = m.ruleset({22}, [], web=True)
        with patch.object(m, "field") as field, patch.object(m, "sub", return_value=valid) as sub:
            m.shield.status(False)
            field.assert_any_call("Temporary firewall bans", "Enabled")
            field.reset_mock()
            sub.return_value = valid.replace("ct state new ", "ct state 0x8 ")
            m.shield.status(False)
            field.assert_any_call("Temporary firewall bans", "Enabled")
            sub.return_value = valid.replace("@web6", "@missing")
            m.shield.status(False)
            field.assert_any_call("Temporary firewall bans", "Unavailable")
        self.running.discard("fail2ban")
        with patch.object(m, "ask", side_effect=["6", "2"]), self.assertRaisesRegex(RuntimeError, "link Fail2ban"):
            m.shield.menu()
