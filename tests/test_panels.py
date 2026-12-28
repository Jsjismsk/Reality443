"""Panel installation, pairing and terminal privacy. All fixtures are local."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

from src import manager as m
from src import panels


SITES = {"mmw": "lists.example.org", "komari": "status.example.org"}
TOKEN = "SyntheticNodeToken1234"


class Panels(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.base = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.node = self.base / "node"
        self.node.mkdir()
        self.out = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for k, value in {"root": self.node, "relay": self.base / "relay", "guard": self.base / "guard",
                         "language": "en", "system": m.Linux("debian")}.items():
            self.mock(m, k, value)
        self.mock(m.system, "path", side_effect=lambda u: self.base / (u + ".service"))
        self.mock(m, "check_dns", return_value=["192.0.2.7"])
        self.mock(m, "check_port")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "ensure_sub_watcher")
        self.mock(m, "remove_sub_watcher")
        self.mock(m, "sub", side_effect=AssertionError("unexpected subprocess"))
        self.mock(m, "rc", return_value=0)
        self.mock(m.platform, "machine", return_value="aarch64")
        self.api = self.mock(m.urllib.request, "urlopen", side_effect=AssertionError("unexpected network request"))

    @staticmethod
    def response(key, version, arch, digest, **extra):
        repo = panels.PANEL_BINARIES[key][0]
        name = f"{key}-linux-{arch}"
        asset = dict(name=name, state="uploaded", digest="sha256:" + digest,
                     browser_download_url=f"https://github.com/{repo}/releases/download/{version}/{name}")
        data = dict(tag_name=version, assets=[asset], prerelease=False, draft=False)
        data.update(extra)
        response = io.BytesIO(json.dumps(data).encode())
        response.url = f"https://api.github.com/repos/{repo}/releases/latest"
        return response

    def test_official_release_choices_for_both_architectures(self):
        for machine, arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            m.platform.machine.return_value = machine
            for app, (repo, version, digests) in panels.PANEL_BINARIES.items():
                self.api.side_effect = [self.response(app, version, arch, digests[arch])]
                tag, checksum, url = m.apps.release(app)
                self.assertEqual(tag, version)
                self.assertEqual(checksum, digests[arch])
                self.assertEqual(url, f"https://github.com/{repo}/releases/download/{version}/{app}-linux-{arch}")
        self.api.side_effect = [self.response("mmw", "v3.2.1", "arm64", "b" * 64)]
        self.assertEqual(m.apps.release("mmw")[:2], ("v3.2.1", "b" * 64))

    def test_no_silent_fallback_after_metadata_or_integrity_failure(self):
        bad = [
            self.response("mmw", "v0.10.1", "arm64", "b" * 64),
            self.response("mmw", "v0.5.2", "arm64", "a" * 64),
            self.response("mmw", "v3.2.1", "arm64", "a" * 64, prerelease=True),
            self.response("mmw", "v3.2.1", "amd64", "a" * 64),
            self.response("mmw", "beta/xyz", "arm64", "a" * 64),
            self.response("mmw", "v3.2.1", "arm64", ""),
            self.response("mmw", "v2.0.0", "arm64", "a" * 64, assets=[]),
        ]
        for response in bad:
            self.api.side_effect = [response]
            with self.assertRaisesRegex(RuntimeError, "digest"):
                m.apps.release("mmw")
        self.api.side_effect = urllib.error.URLError("offline")
        self.assertEqual(m.apps.release("mmw")[0], "v0.10.1")
        self.assertIn("verified build", self.out.getvalue())

    def test_panel_domains_are_valid_distinct_names_and_retry_one_field(self):
        for pair in (dict(SITES, mmw="www.example.org"), dict(SITES, komari=SITES["mmw"])):
            with self.assertRaises(RuntimeError):
                m.apps.check_domains("www.example.org", pair)
        m.check_dns.assert_not_called()
        with patch.object(m.sys.stdin, "isatty", return_value=True), patch.object(
                m, "ask", side_effect=["www.example.org", "Lists.Example.ORG.", "lists.example.org", SITES["komari"]]):
            self.assertEqual(m.apps.prompt_domains("www.example.org"), SITES)
        m.apps.check_domains("www.example.org", SITES)
        self.assertEqual(m.check_dns.call_count, 2)

    def stage(self):
        def fake_download(url, digest, path):
            path.write_bytes(b"fixture")
        self.mock(m, "download", side_effect=fake_download)
        self.mock(m.apps, "release", return_value=("1.7.0", hashlib.sha256(b"fixture").hexdigest(), "url"))
        self.mock(m, "manual_ports", return_value={("TCP", 22000)})
        candidates = self.mock(m, "random_high_port", side_effect=[23456, 23457])
        info = m.apps.stage(self.node, "panels", domains=SITES, exclude={22222})
        self.assertTrue({22222, 22000, 23456} <= candidates.call_args.kwargs["exclude_ports"])
        return info

    def test_local_listeners_permissions_and_service_templates(self):
        config = self.stage()
        self.assertEqual(m.apps.load(self.node, "panels"), config)
        self.assertEqual((self.node / "panels/managed.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual([c.args for c in m.check_port.call_args_list],
                         [("127.0.0.1", 23456), ("127.0.0.1", 23457)])
        for distro in ("debian", "alpine"):
            with patch.object(m, "system", m.Linux(distro)):
                text = m.apps.unit("mmw", config["mmw"])
                self.assertIn("127.0.0.1", text)
                self.assertIn("23456", text)
                self.assertIn("r443mmw", text)
                self.assertIn("/mmw/work", text)
                k = m.apps.unit("komari", config["komari"])
                self.assertIn("server --listen 127.0.0.1:23457", k)
                self.assertIn("r443kom", k)
                self.assertNotIn("0.0.0.0", k + text)
                a = m.apps.unit("komari-agent", {})
                self.assertNotIn(TOKEN, a)
                self.assertIn("monitor.py", a)
                self.assertIn("r443mon", a)

    def test_caddy_vhosts_follow_real_listener_but_do_not_expose_backends(self):
        cfg = self.stage()
        m.sub.side_effect = None
        m.sub.return_value = ""
        for port in (443, 2083):
            d = self.base / str(port)
            d.mkdir()
            c = {"type": "vless", "port": port, "tls": True}
            ib = {"settings": {"clients": [{}]}, "streamSettings": {"realitySettings": {}}}
            with patch.object(m, "link_for", return_value="test"):
                m.render(d, "www.example.org", "x", [(c, ib)], panels=cfg)
            body = (d / "Caddyfile").read_text()
            self.assertEqual(body.count("strict_sni_host on"), 1)
            self.assertEqual(body.count("bind 127.0.0.1"), 3 if port == 443 else 0)
            for app, entry in cfg.items():
                self.assertIn("https://" + entry["domain"] + (":8443 " if port == 443 else " "), body)
                self.assertIn(f'reverse_proxy 127.0.0.1:{entry["port"]}', body)
            self.assertEqual(ib["streamSettings"]["realitySettings"]["xver"], int(port == 443))
            rules = m.ruleset({22}, [c], web=True)
            for p in ("23456", "23457"):
                self.assertNotIn(p, rules)
            self.assertNotIn("sub-", body.split(panels.PANEL_MARKER)[-1])

    def test_delivery_checks_detect_damaged_binary_or_modified_unit(self):
        cfg = self.stage()
        for key, item in cfg.items():
            path = m.system.path("r4-" + key)
            path.write_text(m.apps.unit(key, item))
            m.apps.check_binary("panels", key, item)
        m.apps.check_ownership("panels")
        m.system.path("r4-mmw").write_text("unrelated service")
        with self.assertRaises(RuntimeError):
            m.apps.check_ownership("panels")
        (self.node / "panels/mmw/program").write_bytes(b"modified")
        with self.assertRaises(RuntimeError):
            m.apps.check_binary("panels", "mmw", cfg["mmw"])

    def test_monitor_input_and_private_pairing_link(self):
        base = "https://status.example.org"
        link = base + "/#r4-token=" + TOKEN
        self.assertEqual(m.apps.parse_target(link), (base, TOKEN))
        self.assertEqual(m.apps.parse_target("STATUS.example.org/admin/"), (base, ""))
        self.assertEqual(m.apps.parse_target("https://[2001:db8::1]:8443/"), ("https://[2001:db8::1]:8443", ""))
        for bad in ["http://status.example.org", "https://user:secret@status.example.org",
                    "https://status.example.org/foo", "https://status.example.org/?token=" + TOKEN,
                    "https://status.example.org:0", "https://[::]", base + "#bad", base + "/#r4-token=bad"]:
            with self.subTest(value=bad), self.assertRaises(RuntimeError):
                m.apps.parse_target(bad)
        with patch.object(m, "ask", side_effect=[link, base, TOKEN, "", base, ""]):
            self.assertEqual(m.apps.prompt_agent(), (base, TOKEN))
            self.assertEqual(m.apps.prompt_agent(), (base, TOKEN))
            self.assertIsNone(m.apps.prompt_agent())
            self.assertIsNone(m.apps.prompt_agent())
        self.assertNotIn(TOKEN, self.out.getvalue())
        config = json.loads(m.apps.agent_config((base, TOKEN)))
        self.assertTrue(config["disable_web_ssh"] and config["disable_auto_update"])
        self.assertFalse(config["ignore_unsafe_cert"])
        self.assertEqual(config["endpoint"], base)

    def test_promotion_cancel_does_not_replace_ip_or_publish_a_subscription(self):
        (self.node / "domain").write_text("192.0.2.30")
        self.mock(m, "ask", side_effect=["web.example.org", "lists.example.org", m.Cancelled()])
        self.mock(m, "change_protocol")
        self.mock(m, "promote")
        with self.assertRaises(m.Cancelled):
            m.switch()
        m.change_protocol.assert_not_called()
        m.promote.assert_not_called()
        self.assertEqual(m.domain_of(self.node), "192.0.2.30")

    def test_conflicting_project_cannot_steal_a_panel_name(self):
        self.mock(m.projects, "load", return_value={"projects": [
            {"domain": SITES["mmw"], "kind": "proxy", "value": "http://127.0.0.1:3000", "enabled": False},
        ]})
        with self.assertRaisesRegex(RuntimeError, "another project"):
            m.apps.check_domains("site.example.org", SITES)
        m.check_dns.assert_not_called()

    def test_loopback_only_requires_the_expected_uid_and_no_other_binds(self):
        def line(ip, uid):
            return f"0: {ip}:5BA0 00000000:0000 0A 00 00 00 {uid} 0 0\n"
        local = line("0100007F", 19)
        for v4, v6, expected in (
            (local, "", True), (line("00000000", 19), "", False),
            (line("0100007F", 21), "", False), (local, line("0"*32, 19), False),
        ):
            (self.base / "tcp").write_text("header\n" + v4)
            (self.base / "tcp6").write_text("header\n" + v6)
            with patch.object(panels, "Path", return_value=self.base):
                self.assertEqual(m.apps.local_only(23456, 19), expected)

    def test_menu_contains_addresses_without_the_secrets_or_exit(self):
        cfg = self.stage()
        (self.node / "domain").write_text("web.example.org")
        (self.node / "Caddyfile").touch()
        user = {"name": "safe", "type": "ss", "port": 35000, "server": "web.example.org",
                "r4-relay-host": "front.example.org", "r4-relay-port": 8999,
                "password": TOKEN, "r4-exit-ss": "private.example.org"}
        self.mock(m, "clients", return_value=[user])
        self.mock(m, "feed", return_value=self.node / "sub-confidential")
        for lang in ("zh", "ru", "en"):
            with patch.object(m, "language", lang), patch.object(m, "ask", return_value="0"), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                m.menu()
            shown = out.getvalue()
            for value in ("https://web.example.org", "front.example.org:8999", "SS2022", *SITES.values()):
                self.assertIn(value, shown)
            for value in (TOKEN, "private.example.org", "35000", "sub-confidential"):
                self.assertNotIn(value, shown)
        self.assertEqual(m.apps.active(self.node), cfg)

    def test_error_output_does_not_disclose_node_token(self):
        target = ("https://status.example.org", TOKEN)
        self.mock(m, "download", side_effect=lambda u, s, f: f.write_bytes(b"fixture"))
        self.mock(m.apps, "release", return_value=("1.7.0", hashlib.sha256(b"fixture").hexdigest(), "url"))
        state = m.apps.stage(self.node, "monitor", target=target)
        self.assertNotIn(TOKEN, json.dumps(state) + self.out.getvalue())
        path = self.node / "monitor/komari-agent/config.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn(TOKEN, path.read_text())
        m.apps.check_binary("monitor", "komari-agent", state["komari-agent"])
        data = json.loads(path.read_text())
        data["disable_web_ssh"] = False
        path.write_text(json.dumps(data))
        with self.assertRaises(RuntimeError):
            m.apps.check_binary("monitor", "komari-agent", state["komari-agent"])

    def agent_fixture(self, control=False):
        self.mock(m, "download", side_effect=lambda u, s, f: f.write_bytes(b"fixture"))
        self.mock(m.apps, "release", return_value=("1.7.0", hashlib.sha256(b"fixture").hexdigest(), "url"))
        self.mock(m, "feed", return_value=None)
        self.mock(m.system, "enabled", return_value=True)
        self.mock(m.system, "reload")
        self.mock(m.apps, "motd", self.base / "motd")
        self.mock(m, "must_stop", return_value=True)
        self.mock(m.grp, "getgrnam", return_value=type("Group", (), {"gr_gid": os.getgid()}))
        self.mock(m, "restore_services")
        self.mock(m.apps, "start_agent", return_value=True)
        target = ("https://status.example.org", TOKEN)
        data = m.apps.stage(self.node, "monitor", target=target, control=control)
        m.text(m.system.path("r4-komari-agent"), m.apps.unit("komari-agent", data["komari-agent"]))
        return self.node / "monitor/komari-agent/config.json"

    def test_explicit_agent_permission_selects_root_and_restores_restricted_unit_on_revocation(self):
        path = self.agent_fixture()
        old = json.loads(path.read_bytes())
        self.assertTrue(old["disable_web_ssh"])
        with patch.object(m, "ask", return_value="2"):
            m.apps.set_control()
        self.assertEqual(json.loads(path.read_bytes()), dict(old, disable_web_ssh=False))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        info = m.apps.load(self.node, "monitor")["komari-agent"]
        self.assertEqual(info["access"], "root")
        m.apps.check_binary("monitor", "komari-agent", info)
        unit = m.apps.unit("komari-agent", info)
        for item in ("User=root", "Group=root", "monitor.py --root-agent", "KillMode=control-group",
                     "komari-agent/admin"):
            self.assertIn(item, unit)
        for item in ("CapabilityBoundingSet=", "ProtectSystem=strict", "ProtectHome=yes", "r443mon"):
            self.assertNotIn(item, unit)
        self.assertEqual(m.system.path("r4-komari-agent").read_text(), unit)
        self.assertNotIn(TOKEN, self.out.getvalue() + json.dumps(info) + unit)
        m.apps.start_agent.assert_called_once_with(verify=True)
        with patch.object(m, "ask", return_value="1"):
            m.apps.set_control()
        self.assertEqual(json.loads(path.read_bytes()), old)
        self.assertEqual(m.apps.load(self.node, "monitor")["komari-agent"]["access"], "monitor")
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        unit = m.system.path("r4-komari-agent").read_text()
        self.assertIn("User=r443mon", unit)
        self.assertNotIn("--root-agent", unit)
        self.assertEqual(m.system.reload.call_count, 2)

    def test_agent_permission_failure_does_not_silently_grant_access(self):
        path = self.agent_fixture()
        old = path.read_bytes()
        m.apps.start_agent.side_effect = RuntimeError("offline")
        with patch.object(m, "ask", return_value="2"), self.assertRaisesRegex(RuntimeError, "offline"):
            m.apps.set_control()
        self.assertEqual(old, path.read_bytes())
        self.assertEqual(m.apps.load(self.node, "monitor")["komari-agent"]["access"], "monitor")
        self.assertIn("User=r443mon", m.system.path("r4-komari-agent").read_text())
        m.restore_services.assert_called_once()

    def test_agent_offline_during_revocation_does_not_restore_remote_access(self):
        path = self.agent_fixture(control=True)
        m.apps.start_agent.side_effect = RuntimeError("offline")
        with patch.object(m, "ask", return_value="1"), self.assertRaisesRegex(RuntimeError, "offline"):
            m.apps.set_control()
        self.assertTrue(json.loads(path.read_bytes())["disable_web_ssh"])
        info = m.apps.load(self.node, "monitor")["komari-agent"]
        self.assertEqual(info["access"], "monitor")
        self.assertIn("User=r443mon", m.system.path("r4-komari-agent").read_text())
        m.apps.check_binary("monitor", "komari-agent", info)
        m.restore_services.assert_not_called()

    def test_no_permission_grants_for_primary_or_non_boolean_metadata(self):
        path = self.agent_fixture()
        file = self.node / "monitor/managed.json"
        info = json.loads(file.read_bytes())
        for val in (1, "on", [], None):
            info["komari-agent"]["access"] = val
            file.write_text(json.dumps(info))
            with self.assertRaises(RuntimeError):
                m.apps.load(self.node, "monitor")
        with self.assertRaises(RuntimeError):
            m.apps.agent_config(("https://status.example.org", TOKEN), local=True, control=True)
        m.feed.return_value = self.node / "subscription"
        with self.assertRaises(RuntimeError):
            m.apps.connect(("https://status.example.org", TOKEN), control=True)
        self.assertTrue(json.loads(path.read_bytes())["disable_web_ssh"])

    def test_root_units_use_an_isolated_directory_and_an_explicit_launcher_mode(self):
        self.agent_fixture(control=True)
        info = m.apps.load(self.node, "monitor")["komari-agent"]
        admin = m.apps.agent_work(info)
        self.assertEqual(admin.name, "admin")
        self.assertEqual(admin.stat().st_mode & 0o777, 0o700)
        with patch.object(m, "system", m.Linux("alpine")):
            unit = m.apps.unit("komari-agent", info)
            self.assertIn('command_user="root:root"', unit)
            self.assertIn('directory="' + str(admin) + '"', unit)
            self.assertIn("monitor.py --root-agent", unit)
            self.assertNotIn(TOKEN, unit)
            with self.assertRaises(RuntimeError):
                m.apps.unit("komari-agent", dict(info, local=True))
        admin.rmdir()
        admin.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            m.apps.check_ownership("monitor")

    def test_wrong_privilege_and_readable_admin_credentials_never_pass(self):
        path = self.agent_fixture(control=True)
        info = m.apps.load(self.node, "monitor")["komari-agent"]
        path.chmod(0o640)
        with self.assertRaises(RuntimeError):
            m.apps.check_binary("monitor", "komari-agent", info)
        path.chmod(0o600)
        with self.assertRaises(RuntimeError):
            m.apps.check_binary("monitor", "komari-agent", dict(info, access="monitor"))
        self.assertNotIn(TOKEN, self.out.getvalue())

    def test_remote_control_cancel_leaves_role_and_unit_intact(self):
        path = self.agent_fixture()
        original = path.read_bytes()
        with patch.object(m, "ask", return_value="0"):
            self.assertIs(m.apps.set_control(), m.BACK)
        self.assertEqual(path.read_bytes(), original)
        m.apps.start_agent.assert_not_called()
        m.system.reload.assert_not_called()

    def test_recover_only_this_agent_warning_after_an_abrupt_exit(self):
        self.agent_fixture(control=True)
        info = m.apps.load(self.node, "monitor")["komari-agent"]
        message = m.apps.motd
        note = (b"[Komari] Remote control is enabled on this device\n"
                b"\x1b[33mstatus.example.org\x1b[0m warning as \x1b[33mroot\x1b[0m.\n"
                b"Uninstall Komari Agent: https://komari-document.pages.dev/en/faq/uninstall\n")
        for before in (None, b"", b"local", b"local\n", b"local\n\n"):
            message.unlink(missing_ok=True)
            if before is not None:
                message.write_bytes(before)
            m.apps.remember_notice(info)
            sep = b"" if not before else b"\n" * max(0, 2 - (len(before) - len(before.rstrip(b"\n"))))
            message.write_bytes((before or b"") + sep + note)
            m.apps.restore_notice()
            self.assertEqual(message.read_bytes() if message.exists() else None, before)
            self.assertFalse(m.apps.notice_record.exists())
        m.apps.remember_notice(info)
        message.write_bytes(b"local\n\n" + note + b"added later\n")
        m.apps.restore_notice()
        self.assertEqual(message.read_bytes(), b"local\n\nadded later\n")
        m.apps.remember_notice(info)
        foreign = note.replace(b"status.example.org", b"another.example.org")
        message.write_bytes(foreign)
        with self.assertRaises(RuntimeError):
            m.apps.restore_notice()
        self.assertEqual(message.read_bytes(), foreign)

    def test_disconnect_rewrites_the_service_and_revokes_root(self):
        path = self.agent_fixture(control=True)
        self.mock(m, "forget")
        m.apps.disconnect()
        self.assertFalse(path.exists())
        self.assertTrue((self.node / "monitor/paused").exists())
        metadata = m.apps.check_ownership("monitor")["komari-agent"]
        self.assertEqual(metadata["access"], "monitor")
        self.assertIn("User=r443mon", m.system.path("r4-komari-agent").read_text())
        m.system.reload.assert_called_once()
