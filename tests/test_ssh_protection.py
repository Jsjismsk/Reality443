"""Fail2ban configuration and menu tests using only synthetic SSH records."""

import configparser
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src import manager as m


class SSHProtection(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.patch = lambda *args, **kw: stack.enter_context(patch.object(*args, **kw))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.dict(os.environ, {"SSH_CONNECTION": "", "SSH_CLIENT": ""}))
        self.dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.patch(m, "language", "en")
        self.patch(m, "root", self.dir / "node")
        self.patch(m, "guard", self.dir / "security")
        self.patch(m, "jail", self.dir / "zz-r4.local")
        self.state = m.guard / "ban.json"
        self.patch(m, "locked", side_effect=contextlib.nullcontext)
        self.patch(m, "ssh_ports", return_value={2200, 22})
        self.patch(m.shutil, "which", side_effect=lambda cmd: "/mock/" + cmd)
        self.patch(m.sp, "Popen", side_effect=AssertionError("Unexpected process"))
        self.patch(m.sp, "run", side_effect=self.run_command)
        self.patch(m, "system", m.Linux("debian"))
        self.patch(m.system, "check_tools")
        self.patch(m.system, "reload")
        self.patch(m.system, "exists", side_effect=lambda name: self.installed)
        self.patch(m.system, "enabled", side_effect=lambda name: self.boot)
        self.patch(m, "rc", side_effect=self.service)
        self.patch(m, "sub", side_effect=self.command)
        self.installed = self.running = self.boot = False
        self.bans = {"sshd": [], "sshd-ddos": [], "r4-sshd": []}
        self.inherited = {}
        self.current = None
        self.fail = None
        self.database = "Current database file is:\n`- /var/lib/fail2ban/fail2ban.sqlite3"
        self.unbanned = []

    def run_command(self, args, **kw):
        if args == ["grep", "-P", "r4"]:
            self.assertEqual(kw["input"], b"r4\n")
            return SimpleNamespace(returncode=2)  # BusyBox grep lacks PCRE support.
        self.assertEqual(args, ["fail2ban-client", "status", "sshd"])
        return SimpleNamespace(returncode=0 if self.running else 1)

    def service(self, name, action, quiet=True):
        self.assertEqual(name, "fail2ban")
        if action == "status":
            return 0 if self.running else 3
        self.assertIn(action, ("start", "stop"))
        self.running = action == "start"
        self.current = self.config() if self.running else None
        return 0

    def config(self):
        parsed = configparser.ConfigParser(interpolation=None)
        parsed.read(m.jail)
        return parsed

    def command(self, args):
        for enable in (True, False):
            if args == m.system.boot("fail2ban", enable):
                self.boot = enable
                return ""
        self.assertEqual(args[0], "fail2ban-client")
        op = args[1]
        if self.fail == args[1:]:
            self.fail = None
            raise RuntimeError("injected failure")
        if op == "-d":
            # Detect inherited settings before inserting the R4 list.
            self.assertNotIn("ignoreip", self.config()["sshd"])
            lines = ["['add', 'sshd', 'systemd']"]
            for section, addresses in self.inherited.items():
                if section != "sshd":
                    lines.append(repr(["add", section, "polling"]))
                lines.append(repr(["set", section, "addignoreip", *addresses]))
            return "\n".join(lines)
        if op == "-t":
            self.assertEqual(self.config()["sshd"]["enabled"], "true")
            return ""
        if op == "reload":
            self.current = self.config()
            return ""
        if args[1:] == ["get", "dbfile"]:
            return self.database
        section = args[2]
        if op == "status":
            bans = self.bans[section]
            return f"Currently banned: {len(bans)}\nBanned IP list: {' '.join(bans)}\n"
        if op == "get":
            value = self.current[section][args[3]]
            if args[3] == "ignoreip":
                value = value.replace("%(known/ignoreip)s", " ".join(self.inherited.get(section, [])))
                return "These IP addresses/networks are ignored:\n|- " + "\n|- ".join(value.split())
            return value + "\n"
        self.assertEqual((op, args[3]), ("set", "unbanip"))
        for address in args[4:]:
            self.bans[section].remove(address)
            self.unbanned.append((section, address))
        return ""

    def test_ssh_source_is_normalized_and_unusable_sources_are_skipped(self):
        os.environ["SSH_CLIENT"] = "2001:db8::0009 52500 22"
        os.environ["SSH_CONNECTION"] = "::ffff:192.0.2.39 52500 192.0.2.1 22"
        self.assertEqual(m.ssh_client_ip(), "192.0.2.39")
        for bad in ("::", "::1", "127.0.0.2", "ff02::1", "fe80::1%eth0", "bad"):
            os.environ["SSH_CONNECTION"] = bad + " 52500 192.0.2.1 22"
            self.assertEqual(m.ssh_client_ip(), "2001:db8::9")
        os.environ["SSH_CLIENT"] = ""
        self.assertEqual(m.ssh_client_ip(), "")

    def test_address_list_canonicalization_and_validation(self):
        self.assertEqual(m.allowlist_values(
            "192.0.2.16/32, ::ffff:192.0.2.16，2001:0DB8::a/128 2001:db8::/64 192.0.2.0/24 "
            "::ffff:192.0.2.16/128 ::1/128 127.0.0.0/8"
        ), ["192.0.2.16", "2001:db8::a", "2001:db8::/64", "192.0.2.0/24"])
        for invalid in ("0.0.0.0/0", "::/0", "::", "224.0.0.1", "::ffff:192.0.2.0/120",
                        "::ffff:0.0.0.0/128", "::ffff:224.0.0.1/128",
                        "fe80::1%en0", "192.0.2.4/24", "node.example.org", "0x7f000001",
                        "127.0.0.1\nbantime = 2", "192.0.2.1;id", "192.0.2.9,invalid"):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                m.allowlist_values(invalid)
        m.sub.assert_not_called()

    def test_password_filter_matches_only_final_openssh_failures(self):
        m.protect([])
        section = self.current["sshd"]
        pref = re.compile(section["prefregex"].replace("<F-CONTENT>", "(?P<msg>").replace("</F-CONTENT>", ")"))
        fail = re.compile(section["failregex"].replace("<ADDR>", r"(?P<ip>[a-fA-F0-9.:]+)"))
        for daemon in ("sshd:", "host sshd[23]:", "host auth.info sshd-session[3]:", "sshd-auth[2]:"):
            msg = " Failed password for invalid user u from 192.0.2.7 port 600 ssh2 from 2001:db8::8 port 90 ssh2"
            content = pref.match(daemon + msg)["msg"]
            self.assertEqual(fail.match(content)["ip"], "2001:db8::8")
        for noise in ("Failed publickey for user", "Accepted password for user", "Invalid user user",
                      "maximum authentication attempts exceeded for user",
                      "pam_unix(sshd:auth): authentication failure"):
            self.assertIsNone(fail.match(noise + " from 192.0.2.7 port 100 ssh2"))

    def test_fresh_install_uses_real_ssh_ports_and_persistent_policy(self):
        m.protect(["192.0.2.5"])
        self.assertTrue(self.boot and self.running)
        self.assertEqual(self.current.sections(), ["sshd"])
        conf = self.current["sshd"]
        for key, value in dict(backend="systemd", maxretry="6", bantime="-1", findtime="600",
                               port="22,2200", usedns="no", ignoreself="true").items():
            self.assertEqual(conf[key], value)
        for identity in ("ssh.service", "sshd.service", "_COMM=sshd-session", "_COMM=sshd-auth"):
            self.assertIn(identity, conf["journalmatch"])
        self.assertEqual(conf["ignoreip"].split(), [*m.BAN_LOCAL, "192.0.2.5"])
        self.assertEqual(m._ban_state()["jail_sha256"], hashlib.sha256(m.jail.read_bytes()).hexdigest())
        for path in (self.state, m.jail):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        m.unprotect()
        self.assertFalse(self.boot or self.running or m.jail.exists() or self.state.exists())

    def test_firewall_port_sync_updates_only_the_managed_ssh_ports(self):
        self.bans["sshd"] = ["198.51.100.4"]
        m.protect(["192.0.2.5"])
        before = m.jail.read_text()
        with m.ssh_policy_update({32000, 2200}):
            self.assertEqual(self.current["sshd"]["port"], "2200,32000")
        self.assertEqual(m.jail.read_text(), before.replace("port = 22,2200", "port = 2200,32000"))
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.5"])
        self.assertEqual(self.bans["sshd"], ["198.51.100.4"])
        self.assertFalse(self.unbanned)

    def test_firewall_failure_restores_the_ssh_jail_and_its_digest(self):
        m.protect(["192.0.2.5"])
        before = (m.jail.read_bytes(), self.state.read_bytes())
        for fail in (["-t"], ["reload"], None):
            self.fail = fail
            with self.assertRaisesRegex(RuntimeError, "injected"):
                with m.ssh_policy_update({2233}):
                    raise RuntimeError("injected nft failure")
            self.assertEqual(before, (m.jail.read_bytes(), self.state.read_bytes()))
            self.assertEqual(self.current["sshd"]["port"], "22,2200")

    def test_update_extends_inherited_list_and_unbans_only_matching_addresses(self):
        self.boot = self.running = self.installed = True
        self.inherited["sshd"] = ["203.0.113.14"]
        self.bans["sshd"] = ["192.0.2.16", "192.0.2.17", "2001:db8::1", "198.51.100.16"]
        m.protect([])
        m.protect(["192.0.2.16/31", "2001:db8::1"])
        self.assertIn("%(known/ignoreip)s", self.current["sshd"]["ignoreip"])
        self.assertEqual(self.bans["sshd"], ["198.51.100.16"])
        self.assertEqual(len(self.unbanned), 3)
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.16/31", "2001:db8::1"])
        m.system.check_tools.assert_called_once_with("ban")
        m.unprotect()
        self.assertTrue(self.running and self.boot)

    def test_alpine_uses_syslog_and_existing_secondary_jail(self):
        self.patch(m.system, "systemd", False)
        self.patch(m.system, "id", "alpine")
        self.patch(m, "log_receiver", return_value=True)
        original = Path.exists
        self.patch(Path, "exists", lambda p: p in (Path("/var/log/messages"), Path("/dev/log")) or original(p))
        self.running = self.installed = True
        self.inherited["sshd-ddos"] = ["203.0.113.1"]
        self.bans["sshd-ddos"] = ["192.0.2.8", "203.0.113.8"]
        m.protect(["192.0.2.8"])
        self.assertEqual(self.current["sshd"]["logpath"], "/var/log/messages")
        self.assertEqual(self.current["sshd"]["backend"], "polling")
        self.assertIn("%(known/ignoreip)s", self.current["sshd-ddos"]["ignoreip"])
        self.assertNotIn("%(known/ignoreip)s", self.current["sshd"]["ignoreip"])
        self.assertEqual(self.bans["sshd-ddos"], ["203.0.113.8"])
        self.assertIn("enabled = false", m.ssh_jail_text({22}, {"running": False, "allowlist": []}, set()))
        m.system.check_tools.reset_mock()
        m.protect(["192.0.2.9"])
        m.system.check_tools.assert_called_once_with("ban")

    def test_nested_allowlist_falls_back_to_existing_resolved_tokens(self):
        self.inherited["sshd"] = ["203.0.113.1", "2001:db8:1::/64", "trusted.example.org"]
        self.fail = ["-t"]  # Existing drop-in already interpolates known/ignoreip.
        m.protect(["192.0.2.33"])
        self.assertEqual(self.current["sshd"]["ignoreip"].split(),
                         [*self.inherited["sshd"], *m.BAN_LOCAL, "192.0.2.33"])
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.33"])
        self.assertEqual(sum(c.args[0][-1] == "-t" for c in m.sub.call_args_list), 2)

    def test_stale_syslog_socket_is_started_and_restored_without_changing_original_boot_policy(self):
        self.patch(m.system, "systemd", False)
        self.patch(m.system, "exists", return_value=True)
        self.patch(m.system, "enabled", return_value=False)
        self.patch(m, "log_receiver", side_effect=[False, True, True])
        exists = Path.exists
        self.patch(Path, "exists", lambda p: str(p) in ("/dev/log", "/var/log/messages") or
                   (False if str(p) == "/etc/runlevels/boot/syslog" else exists(p)))
        state = {}
        with patch.object(m, "rc", side_effect=[3, 0, 0, 0]) as service, \
                patch.object(m, "sub") as command:
            m.prepare_ssh_log(state)
            self.assertEqual(state, {"syslog_started": True, "syslog_enabled": True})
            m.system.enabled.return_value = True
            m.restore_ssh_log(state)
        self.assertEqual([call.args for call in service.call_args_list],
                         [("syslog", op) for op in ("status", "start", "status", "stop")])
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         [m.system.boot("syslog", enabled) for enabled in (True, False)])

    def test_live_log_receiver_does_not_start_a_second_service(self):
        self.patch(m.system, "systemd", False)
        self.patch(m, "log_receiver", return_value=True)
        exists = Path.exists
        self.patch(Path, "exists", lambda p: p == Path("/var/log/messages") or exists(p))
        state = {}
        m.prepare_ssh_log(state)
        m.restore_ssh_log(state)
        self.assertEqual(state, {})
        m.sub.assert_not_called()
        m.rc.assert_not_called()

    def test_nested_allowlist_rejects_unsafe_tokens_and_rolls_back(self):
        m.protect([])
        before = (m.jail.read_bytes(), self.state.read_bytes())
        self.inherited["sshd"] = ["203.0.113.1\nbantime = 0"]
        self.fail = ["-t"]
        with self.assertRaises(RuntimeError):
            m.protect(["192.0.2.3"])
        self.assertEqual((m.jail.read_bytes(), self.state.read_bytes()), before)

    def test_failed_updates_restore_policy_and_never_unban(self):
        self.bans["sshd"] = ["192.0.2.9"]
        m.protect(["192.0.2.1"])
        before = (m.jail.read_bytes(), self.state.read_bytes())
        for point in (["-d"], ["-t"], ["reload"], ["get", "sshd", "ignoreip"]):
            with self.subTest(point=point):
                self.fail = point
                with self.assertRaisesRegex(RuntimeError, "injected"):
                    m.protect(["192.0.2.9"])
                self.assertEqual((m.jail.read_bytes(), self.state.read_bytes()), before)
                self.assertIn("192.0.2.1", self.current["sshd"]["ignoreip"])
                self.assertEqual(self.unbanned, [])
                self.assertTrue(self.running and self.boot)

    def test_first_install_failure_restores_boot_and_running_state(self):
        self.fail = ["get", "dbfile"]
        with self.assertRaisesRegex(RuntimeError, "injected"):
            m.protect(["192.0.2.10"])
        self.assertFalse(self.running or self.boot or self.state.exists() or m.jail.exists())

    def test_failed_update_respects_manually_stopped_and_disabled_service(self):
        m.protect([])
        self.running = self.boot = False
        self.fail = ["get", "dbfile"]
        with self.assertRaisesRegex(RuntimeError, "injected"):
            m.protect(["192.0.2.10"])
        self.assertFalse(self.running or self.boot)
        self.assertEqual(m._ban_state()["allowlist"], [])

    def test_nonpersistent_databases_show_warning(self):
        for db in ("Database currently disabled", "Current database file is:\n`- :memory:"):
            with self.subTest(db=db):
                self.database = db
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    m.protect([])
                self.assertIn("persistence is disabled", out.getvalue())
                self.assertTrue(self.running)

    def test_unban_failure_keeps_verified_allowlist(self):
        self.bans["sshd"] = ["192.0.2.10"]
        self.fail = ["set", "sshd", "unbanip", "192.0.2.10"]
        m.protect(["192.0.2.10"])
        self.assertIn("Allowlist saved", self.out.getvalue())
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.10"])
        self.assertTrue(self.running and self.boot)

    def test_legacy_drop_in_upgrade_preserves_original_service_state(self):
        self.running = self.boot = True
        m.security_dir()
        body = b"# R4 ssh protection\n[r4-sshd]\nbantime = 3600\n"
        m.jail.write_bytes(body)
        self.state.write_text(json.dumps(dict(section="r4-sshd", running=True, installed=True,
                                               boot=False, jail_sha256=hashlib.sha256(body).hexdigest())))
        m.ban_status()
        self.assertIn("1 hour", self.out.getvalue())
        m.protect(["192.0.2.8"])
        self.assertEqual(m._ban_state()["section"], "sshd")
        self.assertNotIn("[r4-sshd]", m.jail.read_text())
        m.unprotect()
        self.assertFalse(self.boot)
        self.assertTrue(self.running)

    def test_tampered_drop_in_cannot_be_overwritten_or_removed(self):
        m.protect([])
        m.jail.write_bytes(m.jail.read_bytes() + b"# local edit\n")
        before = m.jail.read_bytes()
        for action in (m.protect, m.unprotect):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(m.jail.read_bytes(), before)

    def test_menu_adds_current_address_and_confirms_before_removing(self):
        os.environ["SSH_CONNECTION"] = "192.0.2.9 50000 198.51.100.2 22"
        self.patch(m, "ask", side_effect=["", "3", "1", "0", "3", "1", "1"])
        m.protection_menu()
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.9"])
        m.allowlist_menu()
        self.assertEqual(m._ban_state()["allowlist"], ["192.0.2.9"])
        m.allowlist_menu()
        self.assertEqual(m._ban_state()["allowlist"], [])

    def test_blank_without_known_source_cancels_before_modifying_anything(self):
        self.patch(m, "ask", return_value="")
        with self.assertRaises(m.Cancelled):
            m.protection_menu()
        self.assertFalse(m.jail.exists() or self.state.exists())
        m.system.check_tools.assert_not_called()
        m.sub.assert_not_called()

    def test_single_unban_is_separate_from_allowlist(self):
        m.protect([])
        self.bans["sshd"] = ["192.0.2.17", "2001:db8::a"]
        self.patch(m, "ask", side_effect=["", "192.0.2.59", "2001:db8::000a"])
        m.unban_menu()
        with self.assertRaisesRegex(RuntimeError, "not banned"):
            m.unban_menu()
        m.unban_menu()
        self.assertEqual(self.unbanned, [("sshd", "2001:db8::a")])
        self.assertEqual(m._ban_state()["allowlist"], [])
