"""Offline failure injection for service, firewall and Realm transitions."""

import contextlib
import hashlib
import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import manager as m


def route(port=31000, host="192.0.2.12"):
    return dict(host=host, port=port, remote=port, tcp=True, udp=True)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.d = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.mock(m, "language", "en")
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.system, "path", side_effect=lambda name: self.d / (name + ".service"))
        self.mock(m.system, "exists", side_effect=lambda name: m.system.path(name).is_file())
        self.mock(m.system, "reload")
        self.mock(m.system, "boot", side_effect=lambda name, enable: ["boot", name, enable])
        self.running = set()
        self.enabled = set()
        self.mock(m.system, "enabled", side_effect=self.enabled.__contains__)
        self.mock(m, "rc", side_effect=self.service)
        self.mock(m, "sub", side_effect=self.command)
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected process"))
        self.mock(m.socket, "getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.12", 31000)),
        ])
        self.mock(m.socket, "socket").return_value.__enter__.return_value.getsockname.return_value = (
            "198.51.100.20", 40960,
        )
        self.mock(m, "bind_address", return_value="0.0.0.0")
        self.original_ssh_ports = m.ssh_ports
        self.mock(m, "ssh_ports", return_value={22})
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m, "root", self.d / "node")
        self.mock(m, "guard", self.d / "guard")
        self.mock(m, "guard_unit", m.system.path("r4-guard"))
        self.mock(m, "jail", self.d / "jail.local")
        self.mock(m, "relay", self.d / "relay")
        self.mock(m, "relay_unit", m.system.path("r4-relay"))
        self.mock(m, "netunit", m.system.path("r4-network"))
        self.original_firewall = m.sync_firewall
        for key in ("disable_net", "clear_hy2_hop", "sync_hy2_hop", "sync_firewall",
                    "launch", "demote", "feed"):
            self.mock(m, key)
        m.feed.return_value = None
        self.original_relay_start = m.relay_start
        self.mock(m, "relay_start", side_effect=self.start)
        m.relay.mkdir()
        (m.relay / "realm").touch()
        m.relay_unit.write_text(m.RELAY_INIT)

    def service(self, name, action, quiet=True):
        if action == "status":
            return 0 if name in self.running else 3
        if action == "stop":
            self.running.discard(name)
        elif action == "start":
            self.running.add(name)
        else:
            self.fail("Unexpected service operation")
        return 0

    def command(self, args, *rest):
        if args[0] == "boot":
            _, name, enable = args
            (self.enabled.add if enable else self.enabled.discard)(name)
        elif args[:2] != ["fail2ban-client", "reload"]:
            self.fail("Unexpected external command")
        return ""

    def node(self):
        m.root.mkdir()
        (m.root / "domain").write_text("example.org")
        for u in m.node_units():
            m.system.path(u).write_text("# Managed by Reality443\n")
            self.enabled.add(u)
            self.running.add(u)

    def start(self, routes):
        self.running.add("r4-relay")
        self.enabled.add("r4-relay")
        (m.relay / "active").touch()
        m.sync_firewall()

    def test_failed_new_relay_preserves_primary_and_tuning(self):
        self.node()
        m.feed.return_value = True
        m.relay_start.side_effect = RuntimeError("bind")
        with self.assertRaisesRegex(RuntimeError, "bind"):
            m.enter_relay([route()])
        self.assertEqual(self.running, {"r443-xray"})
        self.assertEqual(self.enabled, {"r443-xray"})
        self.assertFalse((m.root / ".stopped").exists())
        self.assertFalse(m.front_active())
        self.assertFalse((m.relay / "routes.json").exists())
        self.assertFalse((m.relay / "realm.json").exists())
        m.demote.assert_not_called()
        m.disable_net.assert_not_called()
        m.launch.assert_not_called()

    def test_failed_relay_edit_restores_exact_files_and_routes(self):
        m.enter_relay([route()])
        old = {f: f.read_bytes() for f in m.relay.iterdir()}
        def start(rows):
            if rows[0]["port"] == 32000:
                raise RuntimeError("new configuration failed")
            self.start(rows)
        m.relay_start.side_effect = start
        with self.assertRaisesRegex(RuntimeError, "new configuration failed"):
            m.enter_relay([route(32000)])
        self.assertEqual(old, {f: f.read_bytes() for f in m.relay.iterdir()})
        self.assertEqual(self.enabled, {"r4-relay"})
        self.assertEqual(self.running, {"r4-relay"})

    def test_relay_stop_keeps_the_node_stopped_and_routes_available(self):
        self.node()
        m.feed.return_value = True
        m.enter_relay([route()])
        m.demote.assert_not_called()
        m.disable_net.assert_called_once_with()
        m.stop_relay()
        self.assertFalse(m.front_active())
        self.assertTrue((m.root / ".stopped").is_file())
        self.assertEqual(m.relay_records(), [route()])
        self.assertFalse(self.enabled or self.running)
        m.launch.assert_not_called()

    def test_relay_restore_on_failed_firewall_update(self):
        m.enter_relay([route()])
        m.sync_firewall.side_effect = [RuntimeError("rules"), None]
        with self.assertRaisesRegex(RuntimeError, "rules"):
            m.stop_relay()
        self.assertTrue(m.front_active())
        self.assertEqual(self.running, {"r4-relay"})
        self.assertEqual(self.enabled, {"r4-relay"})

    def test_cancelled_wizard_restores_standalone_relay(self):
        m.enter_relay([route()])
        self.mock(m, "wizard", return_value=None)
        with self.assertRaisesRegex(RuntimeError, "Setup cancelled"):
            m.return_node()
        self.assertEqual(self.running, {"r4-relay"})
        self.assertTrue(m.front_active())

    def test_resume_failure_returns_to_relay_without_stopping_twice(self):
        self.node()
        m.enter_relay([route()])
        self.mock(m, "pairs")
        self.mock(m, "sync_feed")
        self.mock(m, "stop_node", wraps=m.stop_node)
        def failing_launch():
            self.running.add("r443-xray")
            raise RuntimeError("startup failed")
        m.launch.side_effect = failing_launch
        with self.assertRaisesRegex(RuntimeError, "startup failed"):
            m.return_node()
        m.stop_node.assert_called_once()
        self.assertTrue((m.root / ".stopped").exists())
        self.assertEqual(self.enabled, {"r4-relay"})
        self.assertEqual(self.running, {"r4-relay"})
        self.assertTrue(m.front_active())

    def test_resume_success_verifies_feed_and_shows_summary_once(self):
        self.node()
        m.enter_relay([route()])
        self.mock(m, "pairs")
        self.mock(m, "sync_feed")
        self.mock(m, "summary")
        m.return_node()
        m.sync_feed.assert_called_once_with(m.root)
        m.launch.assert_called_once()
        m.summary.assert_called_once_with(m.root, True)
        self.assertFalse((m.root / ".stopped").exists())
        self.assertFalse(m.front_active())

    def test_invalid_destination_and_forwarding_loop_preserve_node(self):
        self.node()
        for addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "198.51.100.20"):
            m.socket.getaddrinfo.return_value = [
                (socket.AF_INET, socket.SOCK_DGRAM, 17, "", (addr, 31000)),
            ]
            with self.assertRaisesRegex(RuntimeError, "back to this host"):
                m.enter_relay([route(host="relay.example.org")])
        m.socket.getaddrinfo.side_effect = socket.gaierror()
        with self.assertRaisesRegex(RuntimeError, "resolve"):
            m.enter_relay([route(host="relay.example.org")])
        for invalid in (route(True), route(65536), route(host="0.0.0.0")):
            with self.assertRaises(RuntimeError):
                m.realm_config([invalid], "::")
        m.relay_start.assert_not_called()
        m.disable_net.assert_not_called()
        self.assertEqual(self.running, {"r443-xray"})

    def test_invalid_input_preserves_pending_routes(self):
        self.mock(m, "choose", side_effect=["1", "1", "1", "2", "3"])
        self.mock(m, "ask", side_effect=[
            "192.0.2.12", "31000", "bad", "31001", "192.0.2.12", "port", "99",
        ])
        m.relay_menu()
        self.assertEqual(m.relay_records(), [route()])
        for hint in ("full domain name", "65535", "Invalid selection"):
            self.assertIn(hint, self.out.getvalue())

    def test_ssh_ports_match_real_listeners_and_current_connection(self):
        self.mock(m.shutil, "which", return_value="sshd")
        m.sp.run.side_effect = None
        m.sp.run.return_value = SimpleNamespace(
            returncode=0, stdout="port 22\nlistenaddress 0.0.0.0:2200\nlistenaddress [::]:2201\n"
        )
        with patch.dict(m.os.environ, SSH_CONNECTION="192.0.2.1 32345 192.0.2.2 2202"):
            self.assertEqual(self.original_ssh_ports(), {2200, 2201, 2202})
        with patch.dict(m.os.environ, SSH_CONNECTION=""):
            m.sp.run.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "SSH ports"):
                self.original_ssh_ports()

    def test_listener_check_counts_only_bound_sockets_of_the_realm_process(self):
        def proc(*parts):
            return self.d.joinpath(parts[0].lstrip("/"), *parts[1:])
        fd = proc("/proc", "42", "fd")
        fd.mkdir(parents=True)
        (fd / "8").symlink_to("socket:[10]")
        (fd / "9").symlink_to("socket:[11]")
        net = proc("/proc/net")
        net.mkdir()
        self.mock(m, "Path", side_effect=proc)
        def entry(proto, state, inode):
            (net / proto).write_text(
                f"header\n0: 00000000:7918 00000000:0000 {state} 0 0 0 0 0 {inode}\n"
            )
        requests = [route()]
        entry("tcp6", "0A", 10)
        entry("udp", "07", 999)
        self.assertEqual(m._missing_realm_listener(42, requests), "UDP 31000")
        entry("udp", "01", 11)
        self.assertEqual(m._missing_realm_listener(42, requests), "UDP 31000")
        entry("udp", "07", 11)
        self.assertEqual(m._missing_realm_listener(42, requests), "")

    def test_relay_start_waits_for_bind_before_publishing_active_state(self):
        self.mock(m.time, "sleep")
        probe = self.mock(m, "_missing_realm_listener", side_effect=["TCP 31000", ""])
        m.sub.side_effect = ["42", "42", ""]
        m.system.enabled.side_effect = [False, True]
        self.original_relay_start([route()])
        self.assertEqual(probe.call_count, 2)
        self.assertTrue(m.front_active())
        m.sync_firewall.assert_called_once()

    def test_relay_editor_rejects_concurrent_change(self):
        self.mock(m, "relay_records", side_effect=[[route()], [route(32000)]])
        self.mock(m, "choose", return_value="3")
        with self.assertRaisesRegex(RuntimeError, "routes changed"):
            m.relay_menu()
        m.relay_start.assert_not_called()

    def test_failed_stop_and_start_sync_rollback(self):
        self.node()
        m.sync_firewall.side_effect = [RuntimeError("fail"), None]
        with self.assertRaisesRegex(RuntimeError, "fail"):
            m.stop_node()
        self.assertFalse((m.root / ".stopped").exists())
        self.assertEqual(self.running, {"r443-xray"})
        self.assertEqual(self.enabled, {"r443-xray"})
        m.sync_firewall.side_effect = None
        m.stop_node()
        m.sync_hy2_hop.side_effect = RuntimeError("hop")
        with self.assertRaisesRegex(RuntimeError, "hop"):
            m.sync_before_launch()
        self.assertTrue((m.root / ".stopped").exists())

    def test_uninstall_checks_all_owners_before_stopping_services(self):
        self.node()
        m.relay_unit.write_text("unowned")
        with self.assertRaises(RuntimeError):
            m.uninstall()
        self.assertEqual(self.running, {"r443-xray"})
        m.disable_net.assert_not_called()
        self.assertTrue((m.root / "domain").is_file())
        m.relay_unit.write_text(m.RELAY_INIT)
        m.guard.symlink_to(m.root)
        with self.assertRaises(RuntimeError):
            m.uninstall()
        self.assertEqual(self.enabled, {"r443-xray"})

    def test_firewall_sync_rejects_foreign_unit_and_symlink(self):
        m.security_dir()
        (m.guard / "enabled").touch()
        m.guard_unit.write_text("other firewall")
        apply = self.mock(m, "nft_apply")
        with self.assertRaisesRegex(RuntimeError, "Unrecognized firewall"):
            self.original_firewall()
        m.guard_unit.write_text(m.GUARD_INIT)
        (m.guard / "input.nft").symlink_to(m.relay_unit)
        with self.assertRaisesRegex(RuntimeError, "not managed"):
            self.original_firewall()
        apply.assert_not_called()
        self.assertEqual(m.relay_unit.read_text(), m.RELAY_INIT)

    def jail_state(self):
        m.security_dir()
        content = b"# R4 ssh protection\n[sshd]\nenabled = true\n"
        m.jail.write_bytes(content)
        state = dict(running=True, boot=True, installed=True, section="sshd", allowlist=[],
                     jail_sha256=hashlib.sha256(content).hexdigest())
        (m.guard / "ban.json").write_text(json.dumps(state))
        return content

    def test_unprotect_restores_original_service(self):
        self.jail_state()
        m.unprotect()
        self.assertFalse(m.jail.exists())
        self.assertEqual(self.running, {"fail2ban"})
        self.assertEqual(self.enabled, {"fail2ban"})
        self.assertFalse((m.guard / "ban.json").exists())

    def test_failed_unprotect_keeps_recovery_data_and_manual_edits(self):
        original = self.jail_state()
        m.jail.write_bytes(original + b"# admin edit\n")
        with self.assertRaisesRegex(RuntimeError, "Manual"):
            m.unprotect()
        m.sub.assert_not_called()
        m.jail.write_bytes(original)
        self.enabled.add("fail2ban")
        self.running.add("fail2ban")
        m.sub.side_effect = RuntimeError("reload failed")
        with self.assertRaisesRegex(RuntimeError, "reload failed"):
            m.unprotect()
        self.assertEqual(m.jail.read_bytes(), original)
        self.assertTrue((m.guard / "ban.json").exists())
