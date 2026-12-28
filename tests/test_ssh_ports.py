"""Local-only checks for detection and per-listener inbound policy."""
import contextlib
import os
import unittest
from unittest.mock import patch

from src import manager as m, ports


class SSHListeners(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.answers = {}
        self.probe = stack.enter_context(patch.object(ports, "_probe",
            side_effect=lambda cmd: self.answers.get(cmd[-1], "")))
        stack.enter_context(patch.object(ports.shutil, "which", return_value="/usr/bin/mock"))
        stack.enter_context(patch.object(ports, "_ssh_owner", side_effect=lambda line: '"sshd",pid=7' in line))
        stack.enter_context(patch.dict(os.environ, SSH_CONNECTION="", SSH_CLIENT=""))
        stack.enter_context(patch.object(m, "language", "en"))

    def test_live_ports_precede_default_config_and_exclude_other_processes(self):
        self.answers["-lntp"] = (
            'LISTEN 0 1024 0.0.0.0:2233 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
            'tcp LISTEN 0 128 [::]:2299 [::]:* users:(("sshd",pid=7,fd=4))\n'
            'LISTEN 0 128 [::1]:2300 [::]:* users:(("sshd",pid=7,fd=5))\n'
            'LISTEN 0 128 *:9998 *:* users:(("sshd-session",pid=44,fd=7))\n'
            'LISTEN 0 128 *:9999 *:* users:(("sshd",pid=8,fd=1))\n')
        self.answers["-T"] = "port 22\nlistenaddress 0.0.0.0:22\n"
        os.environ["SSH_CONNECTION"] = "203.0.113.2 53456 192.0.2.1 2211"
        self.assertEqual(ports.detect_ssh_ports(False), {2211, 2233, 2299})
        self.assertNotIn("sshd", [c.args[0][0] for c in self.probe.call_args_list])

    def test_socket_activation_accepts_only_active_streams(self):
        self.answers["ssh.socket"] = (
            "Listen=0.0.0.0:3040 (Stream)\nListen=[::]:3041 (Stream)\n"
            "Listen=3266 (Datagram)\nListen=/run/other:9999 (Stream)\nActiveState=active\n")
        self.answers["sshd.socket"] = "Listen=[::]:22 (Stream)\nActiveState=inactive\n"
        self.assertEqual(ports.detect_ssh_ports(True), {3040, 3041})

    def test_session_only_never_allows_client_source_port(self):
        os.environ["SSH_CLIENT"] = "2001:db8::2 52500 39000"
        self.assertEqual(ports.detect_ssh_ports(False), {39000})
        for value in ("bad 40000 222", "192.0.2.1 40000 65536", "192.0.2.1 0 3333"):
            with patch.dict(os.environ, SSH_CLIENT=value):
                self.assertEqual(ports.detect_ssh_ports(False), set())
                with self.assertRaisesRegex(RuntimeError, "SSH ports"):
                    m.ssh_ports()

    def test_fallback_listen_addresses_and_multiple_ports(self):
        self.answers["-T"] = "port 22\nlistenaddress 192.0.2.9:3000\nlistenaddress [::]:3001\n"
        self.assertEqual(ports.detect_ssh_ports(False), {3000, 3001})
        self.answers["-T"] = "port 2266\nport 2267\n"
        self.assertEqual(ports.detect_ssh_ports(False), {2266, 2267})
        self.answers["-T"] = "port 22\nlistenaddress 127.0.0.1:22\n"
        self.assertFalse(ports.detect_ssh_ports(False))

    def test_no_guessed_ports_when_probes_fail(self):
        self.answers["-lntp"] = "not a socket list"
        self.assertFalse(ports.detect_ssh_ports(True))
        with self.assertRaisesRegex(RuntimeError, "SSH ports"):
            m.ssh_ports()


class AccessRules(unittest.TestCase):
    def test_scoped_rules_never_publish_internal_ports_or_widen_a_source_policy(self):
        clients = [
            {"type":"ss", "port":32001},
            {"type":"ss", "port":32002, "r4-exit-ss":"ss://fixture"},
            {"type":"socks5", "port":32003, "r4-source":"192.0.2.1/32"},
            {"type":"hysteria2", "port":32004, "ports":"43000-43009"},
        ]
        private = {8443, 18443, 30090}
        manual = {("TCP",p) for p in private | {32003}} | {("UDP",43002)}
        result = m.ruleset({2223},clients,web=True,manual=manual,scoped=True,private=private)
        self.assertIn("policy accept;", result)
        self.assertIn("tcp dport { 80, 443, 2223, 32001, 32002 } accept", result)
        self.assertIn("udp dport { 32001, 32004 } accept",result)
        self.assertIn("ip saddr 192.0.2.1/32 tcp dport 32003 accept",result)
        self.assertIn("tcp dport { 8443, 18443, 30090, 32003 } drop",result)
        self.assertNotIn("43002",result)
        self.assertFalse(m.inbound_rows(result,{2223})[1])

    def test_private_drop_never_blocks_detected_ssh_or_the_other_transport(self):
        result = m.ruleset({2200},[],web=False,scoped=True,private=[2200,9000],
                           manual=[("UDP",9000)])
        self.assertIn("tcp dport { 2200 } accept",result)
        self.assertIn("udp dport { 9000 } accept",result)
        self.assertIn("tcp dport { 9000 } drop",result)
        self.assertNotIn("2200, 9000",result)

    def test_boot_unit_uses_current_inventory(self):
        self.assertIn("r443 firewall-boot", m.Linux("debian").oneshot("r4-guard"))
        with patch.object(m,"require_guard"), patch.object(m,"sync_firewall") as sync:
            m.action("firewall-boot")
        sync.assert_called_once_with(boot=True)
