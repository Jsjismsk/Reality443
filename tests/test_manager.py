import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from src import manager as m

BASE = Path(__file__).resolve().parents[1]


class Profiles(unittest.TestCase):
    def setUp(self):
        clean = contextlib.ExitStack()
        self.addCleanup(clean.close)
        self.d = Path(clean.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: clean.enter_context(patch.object(*a, **kw))
        self.mock(m, "root", self.d)
        self.mock(m, "language", "en")
        self.mock(m, "LANG_FILE", self.d / "lang")
        self.mock(m, "guard", self.d / "guard")
        self.mock(m, "relay", self.d / "relay")
        self.mock(m, "pending", self.d / "pending")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "sync_firewall")
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m, "sub", side_effect=self.binary)
        self.make(self.d, "xhttp")
        self.own = m.link_for(m.client(self.d))
        self.peer = self.own.replace("local.example.org", "second.example.org")

    @staticmethod
    def binary(args):
        if args[1] == "x25519":
            return "PrivateKey: " + "A" * 43 + "\nPassword (PublicKey): " + "B" * 43
        if args[1] == "vlessenc":
            return "\n".join(
                '"decryption": "dummy"\n"encryption": "mlkem768x25519plus.'
                + "a" * n
                + '"'
                for n in (50, 1500)
            )
        return ""

    def make(self, d, mode):
        m.generate(d, "local.example.org", "xray", mode)
        (d / "caddy.json").write_text("{}")

    def test_protocols(self):
        for mode in m.LABELS:
            with self.subTest(mode=mode):
                d = self.d / mode
                d.mkdir()
                self.make(d, mode)
                c = m.client(d)
                self.assertEqual(m.profile(c), mode)
                uri = m.link_for(c)
                self.assertEqual(uri + "\n", (d / "client.txt").read_text())
                u = urlsplit(uri)
                query = parse_qs(u.query)
                out = m.outbound(c)
                server = json.loads((d / "xray.json").read_text())["inbounds"][0]
                self.assertEqual(out["protocol"], server["protocol"])
                self.assertEqual(u.port, m.DEFAULT.get(mode, 443))
                if mode in m.DEFAULT:
                    self.assertEqual(
                        u.scheme,
                        {"enc": "vless", "ss2022": "ss", "socks5": "socks5"}[mode],
                    )
                    self.assertEqual(out["settings"]["port"], u.port)
                    continue
                if mode == "hy2":
                    self.assertEqual(u.scheme, "hysteria2")
                    self.assertEqual(
                        u.username, server["settings"]["clients"][0]["auth"]
                    )
                    self.assertEqual(query["insecure"], ["0"])
                elif mode == "xhttp":
                    self.assertEqual(query["security"], ["tls"])
                    path = server["streamSettings"]["xhttpSettings"]["path"]
                    self.assertEqual(query["path"], [path])
                    self.assertIn(path, (d / "Caddyfile").read_text())
                else:
                    self.assertEqual(query["support-x25519mlkem768"], ["1"])
                    self.assertEqual(len(query["pbk"][0]), 43)
                    self.assertEqual(query["encryption"][0], c["encryption"])
                    self.assertEqual(len(c["encryption"]) > 1000, mode == "mlkem")
                    self.assertEqual(m.outbound(c)["settings"]["id"], u.username)

    def test_replica(self):
        for f in (
            m.subscription,
            m.records,
            m.demote,
            lambda d: m.add_peer(d, self.peer),
            lambda d: m.remove_peer(d, 1),
        ):
            with self.assertRaises(RuntimeError):
                f(self.d)

    def test_demote_clears_feed(self):
        m.promote(self.d)
        first = m.primary_file(self.d)
        m.add_peer(self.d, self.peer)
        self.assertEqual(m.records(self.d), [self.own, self.peer])
        m.demote(self.d)
        self.assertFalse(first.exists())
        self.assertEqual(m.link_for(m.client(self.d)), self.own)
        m.promote(self.d)
        self.assertNotEqual(m.primary_file(self.d), first)
        self.assertEqual(m.records(self.d), [self.own])

    def test_mixed(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        other = "hy2://test@hy.example.org:443/?sni=hy.example.org"
        m.add_peer(self.d, other)
        self.assertEqual(m.records(self.d), [self.own, self.peer, other])
        m.remove_peer(self.d, 1)
        self.assertEqual(m.records(self.d), [self.own, other])
        for n in (-1, 0, 2):
            with self.assertRaises(RuntimeError):
                m.remove_peer(self.d, n)

    def test_reject_invalid_peers(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        for peer in [
            self.own,
            self.peer,
            self.peer + "newname",
            self.peer + "%0D",
            self.peer + "\n" + self.own,
            "https://example.org/sub",
            "vless://broken@bad:443",
            "file:///tmp/x",
        ]:
            with self.assertRaises((RuntimeError, ValueError)):
                m.add_peer(self.d, peer)
        self.assertEqual(m.records(self.d), [self.own, self.peer])

    def test_cancel_role_change(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        self.mock(m, "ask", return_value="n")
        self.mock(m, "warn")
        m.switch()
        self.assertEqual(m.records(self.d), [self.own, self.peer])

    def test_link_one_line(self):
        result = subprocess.check_output(
            [sys.executable, "-I", str(BASE / "r443"), "link", str(self.d)], text=True
        )
        self.assertEqual(result, self.own + "\n")
        (self.d / "client.yaml").chmod(0o644)
        with self.assertRaises(RuntimeError):
            m.client(self.d)

    def test_menu_color(self):
        self.mock(m, "ask", return_value="0")
        self.mock(m.shutil, "which", return_value=None)
        with (
            patch.dict(os.environ, {"TERM": "xterm"}, clear=True),
            contextlib.redirect_stdout(io.StringIO()) as tty,
        ):
            tty.isatty = lambda: True
            m.menu()
            self.assertIn("\033[", tty.getvalue())
            self.assertNotIn("Subscription and secondary links", tty.getvalue())
            m.promote(self.d)
            m.menu()
            self.assertIn("Subscription and secondary links", tty.getvalue())
            self.assertNotIn(self.own, tty.getvalue())
            self.assertNotIn(m.subscription(self.d), tty.getvalue())

    def test_wizard(self):
        self.mock(m, "root", self.d / "missing")
        install = self.mock(m, "install")
        choose = self.mock(m, "choose", side_effect=["1", "1", "1", "2", "3"])
        self.mock(
            m, "ask", side_effect=["a.example.org", "n", "y", "b.example.org", "y"]
        )
        with contextlib.redirect_stdout(io.StringIO()):
            m.wizard()
            install.assert_called_once_with("a.example.org", "x25519", True)
            m.wizard()
            install.assert_called_with("b.example.org", "hy2", False)
        self.assertEqual(choose.call_count, 5)

    def simulate_switch(self, failure):
        d = self.d
        m.promote(d)
        m.add_peer(d, self.peer)
        url = m.subscription(d)
        for key in ["XRAY_UNIT", "XRAY_LOG"]:
            f = d / key
            f.write_text("initial")
            self.mock(m, key, f)
        self.mock(m, "gates")
        self.mock(m, "verify_feed")
        self.mock(m, "summary")
        self.mock(m, "warn")
        self.mock(m, "ok")
        self.mock(m.shutil, "chown")
        self.mock(m.os, "chown")
        self.mock(
            m,
            "prepare_caddy",
            side_effect=lambda p, b: (p / "caddy.json").write_text("{}"),
        )
        reload = self.mock(
            m,
            "reload_node",
            side_effect=[RuntimeError("stop"), None] if failure else [None],
        )
        if failure:
            initial = {f: f.read_bytes() for f in d.rglob("*") if f.is_file()}
            with self.assertRaisesRegex(RuntimeError, "stop"):
                m.change_protocol("x25519")
            self.assertEqual(
                initial, {f: f.read_bytes() for f in d.rglob("*") if f.is_file()}
            )
            self.assertEqual(reload.call_count, 2)
        else:
            m.change_protocol("x25519")
            self.assertNotEqual(m.records(d)[0], self.own)
            self.assertEqual(m.profile(m.client(d)), "x25519")
        self.assertEqual(m.records(d), [m.link_for(m.client(d)), self.peer])
        self.assertEqual(m.subscription(d), url)

    def test_switch_rollback(self):
        self.simulate_switch(True)

    def test_switch_success(self):
        self.simulate_switch(False)

    def test_pack(self):
        sha = hashlib.sha256((BASE / "r443").read_bytes()).hexdigest()
        self.assertIn(sha, (BASE / "install.sh").read_text())
        for f in ["install.sh", "src/tcp-tune.sh"]:
            subprocess.check_call(["sh", "-n", str(BASE / f)])
        self.assertEqual(
            subprocess.check_output(
                ["sh", str(BASE / "install.sh"), "--version"], text=True
            ).strip(),
            m.VERSION,
        )

    def test_firewall_dual_stack(self):
        cs = [
            m.make_pair("local.example.org", "xray", k)[0]
            for k in m.LABELS
            if k != "mlkem"
        ]
        text = m.ruleset({2222}, cs)
        self.assertIn("table inet r4_guard", text)
        self.assertIn("policy drop", text)
        self.assertIn("tcp dport { 80, 443, 1080, 2222, 8388, 8444 }", text)
        self.assertIn("udp dport { 443, 8388 }", text)
        self.assertNotIn("flush ruleset", text)
        self.assertNotIn("18443", text)
        self.assertIn("ipv6-icmp", text)
        self.assertNotIn("443", m.ruleset({2222}, None))

    def test_realm_routes(self):
        route = dict(host="2001:db8::4", port=2000, remote=443, tcp=False, udp=True)
        result = m.realm_config([route], "::")["endpoints"][0]
        self.assertEqual(result["listen"], "[::]:2000")
        self.assertEqual(result["remote"], "[2001:db8::4]:443")
        self.assertTrue(result["network"]["no_tcp"])
        with self.assertRaises(RuntimeError):
            m.realm_config([route, route], "::")
        rules = m.ruleset({2222}, None, [route])
        self.assertIn("udp dport { 2000 }", rules)
        self.assertIn("tcp dport { 2222 }", rules)
        self.assertNotIn("443", rules)

    def test_remote_socks(self):
        c, ib = m.make_pair("local.example.org", "xray", "socks5")
        self.assertIn(ib["listen"], ("::", "0.0.0.0"))
        self.assertEqual(ib["settings"]["auth"], "password")
        self.assertTrue(ib["settings"]["accounts"][0]["pass"])
        self.assertIn("1080", m.ruleset({2222}, [c]))
        c["r4-source"] = "2001:db8::/64"
        rules = m.ruleset({2222}, [c])
        self.assertIn("ip6 saddr 2001:db8::/64 tcp dport 1080 accept", rules)
        self.assertNotIn("443, 1080", rules)

    def test_add_delete_local(self):
        d = self.d
        m.promote(d)
        m.add_peer(d, self.peer)
        url = m.subscription(d)
        for key in ["XRAY_UNIT", "XRAY_LOG"]:
            f = d / key
            f.write_text("initial")
            self.mock(m, key, f)
        for f in ["reload_node", "summary", "verify_feed", "sync_firewall"]:
            self.mock(m, f)
        self.mock(m.shutil, "chown")
        self.mock(
            m,
            "prepare_caddy",
            side_effect=lambda p, b: (p / "caddy.json").write_text("{}"),
        )
        m.change_protocol("x25519", None)
        self.assertEqual(m.records(d)[1:], [self.own, self.peer])
        m.change_protocol("ss2022", None)
        with self.assertRaises(RuntimeError):
            m.change_protocol("ss2022", None)
        self.assertEqual(m.peers_of(d), [self.peer])
        m.change_protocol(None, 0)
        m.change_protocol(None, 0)
        self.assertEqual(m.records(d), [self.own, self.peer])
        m.change_protocol(None, 0)
        self.assertEqual(m.records(d), [self.peer])
        m.remove_peer(d, 1)
        self.assertEqual(m.records(d), [])
        m.change_protocol("enc", None)
        self.assertEqual(m.records(d), m.local_links(d))
        self.assertEqual(m.subscription(d), url)

    def test_forwarder_cannot_export(self):
        self.mock(m, "front_active", return_value=True)
        with self.assertRaises(RuntimeError):
            m.main(["link"])
        with self.assertRaises(RuntimeError):
            m.main(["sub"])

    def test_firewall_requires_second_session(self):
        p = self.d / "pending"
        p.write_text("random\nsame connection")
        self.mock(m, "pending", p)
        with patch.dict(os.environ, {"SSH_CONNECTION": "same connection"}):
            with self.assertRaises(RuntimeError):
                m.confirm_guard()
        self.assertTrue(p.exists())

    def test_uninstall_in_temporary_filesystem(self):
        base = self.d / "testroot"
        base.mkdir()

        def location(path, *args):
            return base.joinpath(str(path).lstrip("/"), *args)

        for sub in ["etc/init.d", "var/log", "usr/local/bin", "run", "root"]:
            (base / sub).mkdir(parents=True, exist_ok=True)
        for unit in m.units:
            location("/etc/init.d", unit).write_text(
                m.unit(unit, "xray", "run", "r443x")
            )
            location("/var/log", unit + ".log").touch()
        node = location("/opt/reality443")
        node.mkdir(parents=True)
        self.make(node, "xhttp")
        self.mock(m, "root", node)
        self.mock(m, "relay", location("/opt/r4-relay"))
        self.mock(m, "guard", location("/etc/r4-security"))
        self.mock(m, "netunit", location("/etc/init.d/r443-cake"))
        self.mock(m, "Path", side_effect=location)
        self.mock(
            m.system, "path", side_effect=lambda name: location("/etc/init.d", name)
        )
        self.mock(m.system, "reload")
        self.mock(m, "ask", return_value="UNINSTALL")
        self.mock(m, "forget")
        self.mock(m, "remove_user")
        undo = self.mock(m, "disable_net")
        target = location("/usr/local/bin/r443")
        target.write_bytes((BASE / "r443").read_bytes())
        alias = target.with_name("r4")
        alias.symlink_to(target)
        keep = target.with_name("other")
        keep.touch()
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            m.uninstall()
        undo.assert_called_once()
        self.assertFalse(target.exists() or node.exists() or alias.is_symlink())
        self.assertTrue(keep.exists())

    def test_domain_preserves_credentials(self):
        for mode in m.LABELS:
            initial = m.make_pair("local.example.org", "xray", mode)
            before = json.dumps(initial)
            c, ib = m.retarget([initial], "local.example.org", "other.example.org")[0]
            self.assertNotIn("local.example.org", json.dumps([c, ib]))
            self.assertEqual(
                json.dumps([c, ib]),
                before.replace("local.example.org", "other.example.org"),
            )
            self.assertEqual(urlsplit(m.link_for(c)).hostname, "other.example.org")

    def test_xhttp_stability_defaults(self):
        d = self.d / "xhttp-stable"
        d.mkdir()
        self.make(d, "xhttp")
        c = m.client(d)
        server_cfg = json.loads((d / "xray.json").read_text())
        inbound = server_cfg["inbounds"][0]
        caddyfile = (d / "Caddyfile").read_text()

        # Server XHTTP mode is auto and TCP keepalive is tuned for mobile NAT
        self.assertEqual(inbound["streamSettings"]["xhttpSettings"]["mode"], "auto")
        sockopt = inbound["streamSettings"]["sockopt"]
        self.assertEqual(sockopt["tcpKeepAliveIdle"], 30)
        self.assertEqual(sockopt["tcpKeepAliveInterval"], 10)
        self.assertTrue(sockopt["tcpNoDelay"])
        self.assertEqual(sockopt["trustedXForwardedFor"], ["127.0.0.1", "::1"])
        self.assertEqual(server_cfg["policy"]["levels"]["0"]["connIdle"], 300)
        self.assertEqual(server_cfg["policy"]["levels"]["0"]["handshake"], 8)

        # Caddy uses h2c upstream with disabled read/write timeouts and instant flush
        self.assertIn("h2c://127.0.0.1:18443", caddyfile)
        self.assertIn("versions h2c 2", caddyfile)
        self.assertIn("flush_interval -1", caddyfile)
        self.assertIn("read_timeout 0", caddyfile)
        self.assertIn("write_timeout 0", caddyfile)
        self.assertIn("read_body 0", caddyfile)
        self.assertIn("write 0", caddyfile)
        self.assertIn("idle 5m", caddyfile)

        # Client specifies alpn h2 and reuse-settings keepalive
        self.assertEqual(c["alpn"], ["h2"])
        self.assertEqual(c["xhttp-opts"]["mode"], "auto")
        self.assertEqual(c["xhttp-opts"]["reuse-settings"]["h-keep-alive-period"], 30)
        self.assertEqual(c["xhttp-opts"]["reuse-settings"]["max-concurrency"], "16-32")

        # URI encodes extra.xmux JSON cleanly without breaking urlencode
        uri = m.link_for(c)
        query = parse_qs(urlsplit(uri).query)
        self.assertEqual(query["mode"], ["auto"])
        self.assertEqual(query["alpn"], ["h2"])
        extra = json.loads(query["extra"][0])
        self.assertEqual(extra["xmux"]["hKeepAlivePeriod"], 30)
        self.assertEqual(extra["xmux"]["hMaxReusableSecs"], "1800-3000")
        self.assertEqual(extra["xmux"]["cMaxReuseTimes"], "64-128")

        # Outbound translates reuse-settings into Xray extra.xmux
        out = m.outbound(c)
        self.assertEqual(out["streamSettings"]["tlsSettings"]["alpn"], ["h2"])
        self.assertEqual(out["streamSettings"]["xhttpSettings"]["mode"], "auto")
        self.assertEqual(
            out["streamSettings"]["xhttpSettings"]["extra"]["xmux"]["hKeepAlivePeriod"],
            30,
        )
        self.assertNotIn("reuse-settings", out["streamSettings"]["xhttpSettings"])

    def test_v2_hashes_and_binary_verification(self):
        expected_keys = {
            "r4-controller-linux-amd64",
            "r4-controller-linux-arm64",
            "r4-agent-linux-amd64",
            "r4-agent-linux-arm64",
        }
        self.assertEqual(set(m.V2_HASHES.keys()), expected_keys)
        for name, digest in m.V2_HASHES.items():
            self.assertEqual(len(digest), 64, name)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in digest), name)

        fake_bin = b"fake-r4-agent-binary"
        fake_sha = hashlib.sha256(fake_bin).hexdigest()
        target_dir = self.d / "bin"
        target_dir.mkdir()
        target_file = target_dir / "r4-agent"
        target_file.write_bytes(fake_bin)
        with (
            patch.dict(m.V2_HASHES, {"r4-agent-linux-amd64": fake_sha}),
            patch.object(m.platform, "machine", return_value="x86_64"),
            patch.object(m, "Path", return_value=target_dir),
            patch.object(m, "download") as dl,
        ):
            # When the existing binary matches the pinned SHA-256, no download occurs.
            got = m.ensure_v2_binary("r4-agent")
            self.assertEqual(got, target_file)
            dl.assert_not_called()

    def test_v2_unit_absolute_paths_openrc_and_systemd(self):
        from src.linux import Linux

        with patch.object(m, "system", Linux("alpine")):
            u = m.unit("r4-controller", "/usr/local/bin/r4-controller", "--data-dir /opt/reality443/controller", "root")
            self.assertIn('command="/usr/local/bin/r4-controller"', u)
            self.assertNotIn("/opt/reality443//usr/local/bin", u)

        with patch.object(m, "system", Linux("ubuntu")):
            ctrl_u = m.unit("r4-controller", "/usr/local/bin/r4-controller", "--data-dir /opt/reality443/controller", "root")
            self.assertIn("ExecStart=/usr/local/bin/r4-controller", ctrl_u)
            self.assertIn("CapabilityBoundingSet=CAP_NET_BIND_SERVICE", ctrl_u)
            ag_u = m.unit("r4-agent", "/usr/local/bin/r4-agent", "--data-dir /opt/reality443/agent", "root")
            self.assertIn("ExecStart=/usr/local/bin/r4-agent", ag_u)
            self.assertNotIn("CapabilityBoundingSet", ag_u)
            self.assertNotIn("NoNewPrivileges", ag_u)

    def test_controller_and_agent_idempotent_install(self):
        from src.linux import Linux

        ctrl_dir = self.d / "controller"
        ag_dir = self.d / "agent"
        unit_dir = self.d / "units"
        unit_dir.mkdir()
        ctrl_bin = self.d / "r4-controller"
        ag_bin = self.d / "r4-agent"
        ctrl_bin.write_text("#!/bin/sh\n")
        ag_bin.write_text("#!/bin/sh\n")
        fake_caddy = ctrl_dir / "caddy"
        ctrl_dir.mkdir()
        fake_caddy.write_text("#!/bin/sh\n")

        sys_mock = Linux("ubuntu")
        with (
            patch.object(m, "system", sys_mock),
            patch.object(sys_mock, "path", side_effect=lambda name: unit_dir / f"{name}.service"),
            patch.object(sys_mock, "reload"),
            patch.object(sys_mock, "boot", return_value=["true"]),
            patch.object(m, "CONTROLLER_DIR", ctrl_dir),
            patch.object(m, "AGENT_DIR", ag_dir),
            patch.object(m, "CONTROLLER_BIN", ctrl_bin),
            patch.object(m, "AGENT_BIN", ag_bin),
            patch.object(m.platform, "machine", return_value="x86_64"),
            patch.object(m, "ensure_v2_binary", side_effect=lambda k: ctrl_bin if k == "r4-controller" else ag_bin),
            patch.object(m, "node_ready", return_value=False),
            patch.object(m, "port_busy", return_value=False),
            patch.object(m, "sync_firewall"),
            patch.object(m.time, "sleep"),
            patch.object(m, "sub", return_value="Panel path: /r4-abc123\n"),
            patch.object(m.sp, "run", return_value=SimpleNamespace(returncode=0)),
            patch.object(m, "choose", side_effect=["1", "1", "1", "1"]),
            patch.object(
                m,
                "ask",
                side_effect=[
                    "lax2.example.com", "9443", "9444", "",
                    "lax2.example.com", "9443", "9444", "ValidPass!1",
                    "203.0.113.5", "",
                    "", "wss://lax2.example.com:9444",
                ],
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            # Running both installers twice in a row must overwrite idempotently without FileExistsError.
            m.controller_menu()
            m.controller_menu()
            self.assertIn("lax2.example.com", (ctrl_dir / "Caddyfile").read_text())
            self.assertIn("/r4-abc123*", (ctrl_dir / "Caddyfile").read_text())
            self.assertTrue((unit_dir / "r4-controller.service").is_file())
            self.assertTrue((unit_dir / "r4-controller-web.service").is_file())

            m.agent_menu()
            m.agent_menu()
            self.assertIn("--mode both --endpoint local.example.org", (unit_dir / "r4-agent.service").read_text())

    def test_firewall_includes_v2_agent_and_controller_ports(self):
        ctrl_dir = self.d / "ctrl"
        ag_dir = self.d / "ag"
        ctrl_dir.mkdir()
        ag_dir.mkdir()
        (ctrl_dir / "ports.json").write_text(json.dumps({"listen_port": 9443, "agent_port": 9444, "tls_port": 9445}))
        (ag_dir / "identity.json").write_text(json.dumps({"mode": "both", "port": 59446}))
        with patch.object(m, "CONTROLLER_DIR", ctrl_dir), patch.object(m, "AGENT_DIR", ag_dir):
            rules = m.ruleset({22}, None)
            self.assertIn("9444", rules)
            self.assertIn("9445", rules)
            self.assertIn("59446", rules)
            self.assertNotIn("9443", rules)

    def test_change_domain_failed_download_and_resume(self):
        d = self.d
        m.promote(d)
        m.add_peer(d, self.peer)
        token = m.feed(d).name
        (d / "www/index.html").write_text("custom page")
        for key in ["XRAY_UNIT", "XRAY_LOG"]:
            f = d / key
            f.write_text("initial")
            self.mock(m, key, f)
        self.mock(m.system, "enabled", return_value=False)
        self.mock(m, "existing_cert", return_value=False)
        self.mock(m, "ensure_certificate", side_effect=[RuntimeError("404"), None])
        self.mock(m, "restore_services")
        self.mock(m, "reload_node")
        self.mock(m, "verify_feed")
        self.mock(m, "preflight")
        self.mock(m, "summary")
        self.mock(m, "warn")
        self.mock(m, "ok")
        self.mock(m.shutil, "chown")
        self.mock(m.os, "chown")
        self.mock(
            m,
            "prepare_caddy",
            side_effect=lambda p, b: (p / "caddy.json").write_text("{}"),
        )
        with self.assertRaisesRegex(RuntimeError, "404"):
            m.change_protocol(None, None, new_domain="other.example.org")
        self.assertEqual(m.domain_of(d), "local.example.org")
        self.assertEqual(m.records(d), [self.own, self.peer])
        m.change_protocol(None, None, new_domain="other.example.org")
        self.assertEqual(
            m.records(d),
            [self.own.replace("local.example.org", "other.example.org"), self.peer],
        )
        self.assertEqual(m.subscription(d), "https://other.example.org/" + token)
        self.assertEqual((d / "www/index.html").read_text(), "custom page")

    def test_tty_colors_and_controller_menu_output(self):
        import ast
        import io

        valid_tones = {
            "cyan",
            "green",
            "white",
            "amber",
            "red",
            "muted",
            "purple",
            "badge",
        }
        src_path = Path(__file__).resolve().parent.parent / "src" / "manager.py"
        tree = ast.parse(src_path.read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id == "paint" and len(node.args) >= 2:
                arg = node.args[1]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    self.assertIn(arg.value, valid_tones, f"Invalid paint tone at line {node.lineno}")
            elif node.func.id == "field" and len(node.args) >= 3:
                arg = node.args[2]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    self.assertIn(arg.value, valid_tones, f"Invalid field tone at line {node.lineno}")

        buf = io.StringIO()
        buf.isatty = lambda: True
        with patch.object(m.sys, "stdout", buf), patch.dict(
            m.os.environ, {"TERM": "xterm-256color"}, clear=False
        ):
            m.os.environ.pop("NO_COLOR", None)
            self.assertIn("\033[1;33m", m.paint("ok", "amber"))
            self.assertIn("\033[1;37m", m.paint("ok", "nonexistent"))

        ctrl_dir = self.d / "controller"
        ctrl_bin = self.d / "r4-controller"
        ctrl_bin.write_text("#!/bin/sh\n")
        unit_file = self.d / "r4-controller.service"
        self.mock(m, "CONTROLLER_DIR", ctrl_dir)
        self.mock(m, "CONTROLLER_BIN", ctrl_bin)
        self.mock(m, "ensure_v2_binary", return_value=ctrl_bin)
        self.mock(m, "ensure_controller_caddy")
        self.mock(m, "sync_firewall")
        self.mock(m, "node_ready", return_value=False)
        self.mock(m, "port_busy", return_value=False)
        self.mock(m, "choose", return_value="1")
        self.mock(
            m,
            "ask",
            side_effect=["panel.example.com", "9443", "9444", ""],
        )
        self.mock(m.system, "exists", return_value=False)
        self.mock(m.system, "path", return_value=unit_file)
        self.mock(m.system, "reload")
        self.mock(m.system, "boot", return_value=["true"])
        self.mock(m, "rc", return_value=0)
        self.mock(m.time, "sleep")
        self.mock(m.sp, "run", return_value=SimpleNamespace(returncode=0))
        self.mock(m, "sub", return_value="Panel path:     /r4-abc123\n")

        out_buf = io.StringIO()
        out_buf.isatty = lambda: True
        with patch.object(m.sys, "stdout", out_buf), patch.dict(
            m.os.environ, {"TERM": "xterm-256color"}, clear=False
        ):
            m.os.environ.pop("NO_COLOR", None)
            m.controller_menu()
        out = out_buf.getvalue()
        self.assertIn("https://panel.example.com/r4-abc123/", out)
        self.assertIn("Username", out)
        self.assertIn("Password", out)
        self.assertIn("wss://panel.example.com:9444", out)
        self.assertIn("Tip", out)
        self.assertIn("\033[1;33m", out)

        saved = json.loads((ctrl_dir / "ports.json").read_text())
        self.assertTrue(saved["use_caddy"])
        self.assertEqual(saved["panel_url"], "https://panel.example.com/r4-abc123/")
        self.assertEqual(saved["agent_url"], "wss://panel.example.com:9444")

    def test_v2_tcp_ports_includes_caddy_http_https(self):
        ctrl_dir = self.d / "controller-fw"
        agent_dir = self.d / "agent-fw"
        ctrl_dir.mkdir()
        (ctrl_dir / "ports.json").write_text(
            json.dumps({"agent_port": 9444, "tls_port": 0, "use_caddy": True})
        )
        self.mock(m, "CONTROLLER_DIR", ctrl_dir)
        self.mock(m, "AGENT_DIR", agent_dir)
        self.assertEqual(m._v2_tcp_ports(), {80, 443, 9444})

    def test_update_v2_cmd_updates_and_restarts_installed_binaries(self):
        ctrl_bin = self.d / "r4-controller"
        agent_bin = self.d / "r4-agent"
        ctrl_bin.write_text("#!/bin/sh\n")
        agent_bin.write_text("#!/bin/sh\n")
        self.mock(m, "CONTROLLER_BIN", ctrl_bin)
        self.mock(m, "AGENT_BIN", agent_bin)
        ensure_mock = self.mock(
            m,
            "ensure_v2_binary",
            side_effect=lambda k: ctrl_bin if k == "r4-controller" else agent_bin,
        )
        self.mock(m.system, "exists", return_value=True)
        rc_mock = self.mock(m, "rc", return_value=0)
        self.mock(m.time, "sleep")
        self.mock(m, "sub", return_value="2.0.4\n")
        ok_mock = self.mock(m, "ok")

        m.update_v2_cmd()

        self.assertEqual(
            [c.args[0] for c in ensure_mock.call_args_list],
            ["r4-controller", "r4-agent"],
        )
        self.assertEqual(
            [c.args[:2] for c in rc_mock.call_args_list],
            [
                ("r4-controller", "restart"),
                ("r4-controller", "status"),
                ("r4-agent", "restart"),
                ("r4-agent", "status"),
            ],
        )
        self.assertEqual(ok_mock.call_count, 2)


