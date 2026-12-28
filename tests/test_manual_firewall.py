"""Keep manual exceptions separate from ports owned by active R4 services."""

import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m


SSH = 2222
SOCKS = {"type": "socks5", "port": 31000, "r4-source": "2001:db8::/64"}
SS = {"type": "ss", "port": 31001}
CHAIN = {"type": "ss", "port": 31002, "r4-exit-ss": "ss://private@exit.example.org:6000"}
HY2 = {"type": "hysteria2", "port": 31003, "ports": "40000-40199"}
REALITY = {"type": "vless", "port": 443, "tls": True, "r4-relay-port": 5443}
ROUTE = {"host": "relay.example.org", "port": 31004, "remote": 6000, "tcp": True, "udp": False}


class ManualFirewall(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        for name in ("root", "relay", "guard", "guard_unit"):
            mock(m, name, base / name)
        m.root.mkdir()
        m.relay.mkdir()
        mock(m, "language", "en")
        mock(m, "locked", side_effect=contextlib.nullcontext)
        mock(m, "ssh_ports", side_effect=lambda: {SSH})
        mock(m, "clients", return_value=[])
        mock(m, "relay_records", return_value=[ROUTE])
        mock(m.system, "exists", return_value=False)
        mock(m.system, "boot", return_value=["boot", "r4-guard"])
        mock(m.system, "reload")
        mock(m.shutil, "which", return_value="/usr/sbin/nft")
        mock(m.shutil, "get_terminal_size", return_value=os.terminal_size((120, 40)))
        mock(m.sp, "run", side_effect=AssertionError("Unexpected external command"))
        mock(m.sp, "Popen", side_effect=AssertionError("Unexpected child process"))
        mock(m, "sub", side_effect=self.command)
        self.fail_step = None
        self.live = ""
        m.security_dir()

    def command(self, args, payload=None):
        if args == ["nft", "list", "tables"]:
            return "table inet r4_guard\n" if self.live else ""
        if args == ["boot", "r4-guard"]:
            return ""
        if args == ["nft", "-c", "-f", "-"]:
            step = "check"
        elif args == ["nft", "-f", "-"]:
            step = "apply"
        else:
            self.fail(f"Unexpected command {args!r}")
        if self.fail_step == step:
            self.fail_step = None
            raise RuntimeError("nft " + step + " failed")
        if step == "apply":
            self.live = payload.decode()
        return ""

    def node(self, *clients, web=False):
        (m.root / "domain").touch()
        if web:
            (m.root / "Caddyfile").touch()
        m.clients.return_value = list(clients)

    def rows(self, text=None):
        if text is None:
            text = self.live
            self.assertEqual((m.guard / "input.nft").read_text(), text)
        rows, unknown = m.inbound_rows(text, {SSH})
        self.assertFalse(unknown)
        result = [(transport, port, source) for _, transport, port, source in rows]
        self.assertEqual(len(result), len(set(result)))
        return set(result)

    def snapshot(self):
        return self.live, {p.name: p.read_bytes() for p in m.guard.iterdir() if p.is_file()}

    def test_manual_entries_do_not_override_restricted_sources_or_hopping(self):
        cs = [SOCKS, SS, CHAIN, HY2, REALITY]
        original = m.ruleset({SSH}, cs)
        self.assertEqual(m.ruleset({SSH}, cs, manual=set()), original)
        manual = {("TCP", SSH), ("TCP", 443), ("TCP", 31000), ("UDP", 31001),
                  ("UDP", 40000), ("UDP", 40199), ("TCP", 8000), ("UDP", 8000)}
        data = m.ruleset({SSH}, cs, manual=manual)
        self.assertEqual(self.rows(data), {
            ("TCP", SSH, "Any"), ("TCP", 80, "Any"), ("TCP", 443, "Any"),
            ("TCP", 31000, "2001:db8::/64"), ("TCP", 31001, "Any"),
            ("UDP", 31001, "Any"), ("TCP", 31002, "Any"), ("UDP", 31003, "Any"),
            ("TCP", 8000, "Any"), ("UDP", 8000, "Any"),
        })
        self.assertIn("udp dport 40000-40199 redirect to :31003", m.hy2_hop_ruleset(cs))

    def test_prepare_before_enable_then_add_and_remove_one_transport(self):
        m.edit_manual_ports({("TCP", 8080), ("UDP", 8080)})
        self.assertEqual(m.manual_ports(), {("TCP", 8080), ("UDP", 8080)})
        self.assertFalse((m.guard / "input.nft").exists())
        m.sub.assert_not_called()
        m.start_guard()
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("TCP", 8080, "Any"), ("UDP", 8080, "Any"),
        })
        m.edit_manual_ports({("TCP", 8080)}, remove=True)
        m.edit_manual_ports({("UDP", 65535)})
        self.assertEqual(m.manual_ports(), {("UDP", 8080), ("UDP", 65535)})
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("UDP", 8080, "Any"), ("UDP", 65535, "Any"),
        })

    def test_menu_expands_and_deduplicates_ranges_then_removes_only_selected_rows(self):
        self.node(SS)
        m.start_guard()
        with patch.object(m, "ask", side_effect=["3", "8080，8081-8082 8081", "2,5"]):
            m.manual_menu(remove=False)
            self.assertEqual(m.manual_ports(), {
                (proto, port) for proto in ("TCP", "UDP") for port in range(8080, 8083)
            })
            m.manual_menu(remove=True)
        self.assertEqual(m.manual_ports(), {
            (proto, port) for proto in ("TCP", "UDP") for port in (8080, 8082)
        })
        self.assertIn(("TCP", 31001, "Any"), self.rows())
        self.assertIn(("UDP", 31001, "Any"), self.rows())

    def test_manual_port_validation_precedes_any_change(self):
        m.start_guard()
        before = self.snapshot()
        self.assertEqual(m.manual_numbers("1-256"), set(range(1, 257)))
        for invalid in ("0", "65536", "1-257", "1-256,300", "82-81", "80;drop", "123abc"):
            with self.subTest(value=invalid), self.assertRaises(RuntimeError):
                m.manual_numbers(invalid)
        for invalid in (("TCP", True), ("UDP", 0), ("TCP", 65536), ("ICMP", 53)):
            with self.subTest(value=invalid), self.assertRaises(RuntimeError):
                m.edit_manual_ports({("TCP", 80), invalid})
        self.assertEqual(self.snapshot(), before)

    def test_untrusted_manual_state_cannot_replace_an_active_ruleset(self):
        m.start_guard()
        path = m.guard / "manual.json"
        for bad in ('[["TCP", false]]', '[["TCP", 65536]]', '[["other", 53]]', 'invalid'):
            path.write_text(bad)
            before = self.snapshot()
            with self.subTest(value=bad), self.assertRaises(RuntimeError):
                m.sync_firewall()
            self.assertEqual(self.snapshot(), before)
        path.unlink()
        untouched = m.root / "untouched"
        untouched.write_text("[]")
        path.symlink_to(untouched)
        with self.assertRaises(RuntimeError):
            m.edit_manual_ports({("UDP", 8000)})
        self.assertTrue(path.is_symlink())
        self.assertEqual(untouched.read_text(), "[]")

    def test_automatic_entries_cannot_be_added_or_deleted_even_in_a_batch(self):
        self.node(SOCKS, SS, CHAIN, HY2, REALITY, web=True)
        m.edit_manual_ports({("TCP", 8100)})
        m.start_guard()
        before = self.snapshot()
        protected = {
            ("TCP", SSH), ("TCP", 80), ("TCP", 443), ("TCP", 31000),
            ("TCP", 31001), ("UDP", 31001), ("TCP", 31002), ("UDP", 31003),
            ("UDP", 40000), ("UDP", 40100), ("UDP", 40199),
        }
        for entry in sorted(protected):
            for remove in (False, True):
                with self.subTest(entry=entry, remove=remove):
                    other = ("TCP", 8100 if remove else 8101)
                    with self.assertRaises(RuntimeError):
                        m.edit_manual_ports({entry, other}, remove=remove)
                    self.assertEqual(self.snapshot(), before)

    def test_same_number_on_another_transport_does_not_change_ownership(self):
        self.node(CHAIN, HY2, web=True)
        m.start_guard()
        manual = {("UDP", 31002), ("TCP", 31003), ("TCP", 40000)}
        m.edit_manual_ports(manual)
        self.assertEqual(m.manual_ports(), manual)
        m.edit_manual_ports(manual, remove=True)
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("TCP", 80, "Any"), ("TCP", 443, "Any"),
            ("TCP", 31002, "Any"), ("UDP", 31003, "Any"),
        })

    def test_later_protocol_takes_ownership_until_it_is_removed(self):
        m.start_guard()
        m.edit_manual_ports({("TCP", 31000), ("UDP", 31000), ("UDP", 40000)})
        self.node(SOCKS, HY2, web=True)
        m.sync_firewall()
        self.assertEqual(m.manual_ports(), {("UDP", 31000)})
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("TCP", 80, "Any"), ("TCP", 443, "Any"),
            ("TCP", 31000, "2001:db8::/64"), ("UDP", 31000, "Any"),
            ("UDP", 31003, "Any"),
        })
        m.clients.return_value = []
        m.sync_firewall()
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("TCP", 80, "Any"), ("TCP", 443, "Any"),
            ("UDP", 31000, "Any"),
        })

    def test_relay_and_stopped_mode_preserve_only_unrelated_manual_entries(self):
        self.node(SS)
        m.start_guard()
        m.edit_manual_ports({("UDP", 31004)})
        (m.root / ".stopped").touch()
        (m.relay / "active").touch()
        m.sync_firewall()
        self.assertEqual(self.rows(), {
            ("TCP", SSH, "Any"), ("TCP", 31004, "Any"), ("UDP", 31004, "Any"),
        })
        for remove in (False, True):
            with self.assertRaises(RuntimeError):
                m.edit_manual_ports({("TCP", 31004)}, remove=remove)
        (m.relay / "active").unlink()
        m.sync_firewall()
        self.assertEqual(self.rows(), {("TCP", SSH, "Any"), ("UDP", 31004, "Any")})
        (m.root / ".stopped").unlink()
        m.sync_firewall()
        self.assertIn(("TCP", 31001, "Any"), self.rows())
        self.assertIn(("UDP", 31001, "Any"), self.rows())
        self.assertEqual(m.manual_ports(), {("UDP", 31004)})

    def test_nft_failure_rolls_back_manual_state_and_saved_rules(self):
        m.start_guard()
        m.edit_manual_ports({("TCP", 8000)})
        before = self.snapshot()
        for step in ("check", "apply"):
            for remove in (False, True):
                with self.subTest(step=step, remove=remove):
                    self.fail_step = step
                    with self.assertRaisesRegex(RuntimeError, "nft " + step):
                        m.edit_manual_ports({("TCP", 8000 if remove else 8001)}, remove=remove)
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual(m.manual_ports(), {("TCP", 8000)})

    def test_failed_automatic_takeover_keeps_previous_manual_entry(self):
        m.start_guard()
        m.edit_manual_ports({("TCP", 31000)})
        before = self.snapshot()
        self.node(SOCKS)
        self.fail_step = "apply"
        with self.assertRaisesRegex(RuntimeError, "nft apply"):
            m.sync_firewall()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(m.manual_ports(), {("TCP", 31000)})

    def test_scoped_setup_strict_switch_and_rule_rollback(self):
        self.node(SS, SOCKS, HY2)
        with patch.object(m, "can_manage_nftables", return_value=True), \
                patch.object(m, "detect_ssh_ports", return_value={SSH}):
            m.sync_firewall()
            self.assertTrue(m.scoped_guard())
            self.assertIn("policy accept;", self.live)
            self.assertIn("tcp dport { 31000 } drop", self.live)
            self.assertIn(("TCP", SSH, "Any"), self.rows())
            before = self.snapshot()
            self.fail_step = "apply"
            with self.assertRaises(RuntimeError):
                m.start_guard()
            self.assertEqual(before, self.snapshot())
            m.start_guard()
            self.assertFalse(m.scoped_guard())
            self.assertIn("policy drop;", self.live)
            m.install_guard(scoped=True)
            self.assertTrue(m.scoped_guard())
            self.assertIn("policy accept;", self.live)

    def test_ssh_detection_failure_preserves_scoped_firewall(self):
        self.node(SS)
        with patch.object(m, "can_manage_nftables", return_value=True), \
                patch.object(m, "detect_ssh_ports", return_value=set()):
            m.sync_firewall()
        before = self.snapshot()
        with patch.object(m, "ssh_ports", side_effect=RuntimeError("SSH ports")), self.assertRaises(RuntimeError):
            m.start_guard()
        self.assertEqual(before, self.snapshot())
        self.assertIn("policy accept;", self.live)

    def test_status_identifies_shared_443_protocols_and_manual_ports(self):
        self.node(REALITY, SS, CHAIN, HY2, SOCKS, web=True)
        m.edit_manual_ports({("TCP", 8099)})
        m.start_guard()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m.show_inbound(self.live, {SSH})
        display = out.getvalue()
        for protocol, port in (
            ("SSH", SSH), ("VLESS", 443), ("REALITY", 443), ("SS2022", 31001),
            ("HY2", 31003), ("SOCKS5", 31000), ("Manual", 8099),
        ):
            with self.subTest(protocol=protocol):
                self.assertRegex(display, rf"{protocol}[^\n]*\b{port}\b")
        self.assertIn("40000-40199", display)
        self.assertIn("2001:db8::/64", display)
        self.assertNotIn("private", display)
        self.assertNotIn("exit.example.org", display)

    def test_live_hopping_requires_both_redirect_and_listener_allow_rule(self):
        self.node(HY2, web=True)
        m.start_guard()
        redirect = m.hy2_hop_ruleset([HY2])
        missing = m.ruleset({SSH}, [], web=True)
        for data, actual, state in (
            (self.live, redirect, "Active"),
            (self.live, redirect.replace(":31003", ":31008"), "Unavailable"),
            (missing, redirect, "Unavailable"),
        ):
            with self.subTest(state=state), patch.object(m, "sub", return_value=actual), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                m.show_inbound(data, {SSH}, live=True)
                self.assertRegex(out.getvalue(), rf"HY2[^\n]*40000-40199[^\n]*31003[^\n]*{state}")
