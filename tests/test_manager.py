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
        self.mock(m, "rc", return_value=0)
        self.mock(m, "check_port")
        self.mock(m.sys.stdin, "isatty", return_value=False)
        self.mock(m, "sync_firewall")
        self.mock(m, "sync_hy2_hop")
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m, "reuse_shadowsocks", return_value=True)  # Downloads are covered in test_ss_install.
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
        # A running installation has both executables. OpenRC validates
        # them by path when listener privileges change.
        (d / "xray").touch()
        (d / "caddy").touch()

    def test_port_and_exit_edits_keep_all_protocol_identities(self):
        for mode in m.LABELS:
            with self.subTest(mode=mode):
                domain = "local.example.org"
                start = 443 if mode in m.REALITY_MODES or mode == "xhttp" else 31000
                items = [m.make_pair(domain, "xray", mode, port=start, hop_range="")]
                client, inbound = items[0]
                before = dict(client)
                settings = dict(inbound["settings"])
                with patch.object(m, "sub", side_effect=AssertionError("unexpected keygen")):
                    self.assertTrue(m.edit_pair(items, 0, "port", 32000, domain))
                    self.assertEqual(client, {**before, "port": 32000})
                    if mode == "xhttp":
                        self.assertEqual((inbound["listen"], inbound["port"]), ("127.0.0.1", 18443))
                    else:
                        self.assertEqual(inbound["port"], 32000)
                    self.assertEqual(inbound["settings"], settings)
                    self.assertTrue(m.edit_pair(items, 0, "port", start, domain))
                    self.assertTrue(m.edit_pair(items, 0, "exit", "ss://aes-256-gcm:SeCreT@exit.example.org:8000", domain))
                    self.assertTrue(m.edit_pair(items, 0, "exit", "", domain))
                    self.assertEqual(client, before)
                    self.assertEqual(inbound["settings"], settings)

    def test_shortcuts_ignore_case_but_values_do_not(self):
        self.assertEqual(m.answer("CaseSensitive"), "CaseSensitive")
        with self.assertRaises(m.Cancelled):
            m.answer(":Q")
        with patch.object(m, "ask", side_effect=["h", "A"]):
            for key in ["H", "a"]:
                self.assertEqual(m.choose("Menu", {key: "Action"}), key)
        with patch.dict(os.environ, {"R4_LANG": "Zh"}):
            self.assertEqual(m.preferred_language(), "zh")
        for cmd in ([sys.executable, "-I", BASE / "r443"], ["sh", BASE / "install.sh"]):
            self.assertEqual(subprocess.check_output([*cmd, "--VeRsIoN"], text=True).strip(), m.VERSION)

    def test_vision_matches_every_generated_export_and_health_client(self):
        allowed = {"x25519", "mlkem", "xhttp-x25519", "xhttp-mlkem", "enc", "ws-enc"}
        self.assertEqual(set(m.VISION_MODES), allowed)
        for mode in m.LABELS:
            with self.subTest(mode=mode):
                c, inbound = m.make_pair(
                    "site.example.org", "xray", mode, port=31123, hop_range="",
                    relay_host="edge.example.org", relay_port=30555,
                )
                url = m.link_for(c)
                self.assertIn("@edge.example.org:30555", url)
                query = parse_qs(urlsplit(url).query)
                expected = "xtls-rprx-vision" if mode in allowed else None
                self.assertEqual(query.get("flow"), [expected] if expected else None)
                self.assertEqual(m.vision_enabled(c), mode in allowed)
                self.assertEqual("Vision" in m.protocol_label(c), mode in allowed)
                self.assertEqual(inbound["settings"].get("clients", [{}])[0].get("flow"), expected)
                self.assertEqual(m.outbound(c)["settings"].get("flow"), expected)
                self.assertEqual(m.uri_to_mihomo(url).get("flow"), expected)
                self.assertEqual(m.mihomo_proxy_from_client(c).get("flow"), expected)
                self.assertEqual(m.node_export([c], []), url)
                self.assertEqual("flow: xtls-rprx-vision" in m.node_export([c], [], True), bool(expected))

    def test_tls_xhttp_rejects_vision_and_peer_state_is_preserved(self):
        c, ib = m.make_pair("site.example.org", "xray", "xhttp", port=443)
        self.assertFalse(m.enable_vision(c, ib))
        c["flow"] = "xtls-rprx-vision"
        for fn in (m.link_for, m.mihomo_proxy_from_client, m.outbound):
            with self.assertRaisesRegex(RuntimeError, "Vision"):
                fn(c)
        peer = self.own.replace("local.example.org", "peer.example.org")
        self.assertEqual(m.node_export([], [peer]), peer)
        self.assertNotIn("flow:", m.node_export([], [peer], True))

    def test_vision_rejects_incomplete_or_mismatched_pairs(self):
        c, ib = m.make_pair("site.example.org", "xray", "xhttp-mlkem")
        ib["settings"]["decryption"] = "none"
        with self.assertRaisesRegex(RuntimeError, "Encryption"):
            m.check_vision_pair(c, ib)
        for client_side in (False, True):
            d = self.d / f"broken-{client_side}"
            d.mkdir()
            m.generate(d, "node.example.org", "xray", "enc", port=21110, web=False)
            path = d / ("client.yaml" if client_side else "xray.json")
            data = json.loads(path.read_text())
            slot = data["proxies"][0] if client_side else data["inbounds"][0]["settings"]["clients"][0]
            slot.pop("flow")
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(RuntimeError, "different Vision settings"):
                m.pairs(d)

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
                if mode in ("hy2", *m.DOMAINLESS_MODES):
                    self.assertGreaterEqual(u.port, m.HIGH_PORT_MIN)
                    self.assertLessEqual(u.port, m.HIGH_PORT_MAX)
                    self.assertNotEqual(u.port, 443)
                else:
                    self.assertEqual(u.port, 443)
                if mode in m.DOMAINLESS_MODES:
                    self.assertEqual(
                        u.scheme,
                        {"enc": "vless", "ws-enc": "vless", "ss2022": "ss", "socks5": "socks5"}[mode],
                    )
                    self.assertEqual(out["settings"]["port"], u.port)
                    if mode in m.ENC_MODES:
                        self.assertEqual(query["flow"], ["xtls-rprx-vision"])
                        self.assertEqual(out["settings"]["flow"], "xtls-rprx-vision")
                    continue
                if mode == "hy2":
                    self.assertEqual(u.scheme, "hysteria2")
                    self.assertEqual(
                        u.username, server["settings"]["clients"][0]["auth"]
                    )
                    self.assertEqual(query["insecure"], ["0"])
                    self.assertEqual(query["mport"], [c["ports"]])
                elif mode == "xhttp":
                    self.assertEqual(query["security"], ["tls"])
                    path = server["streamSettings"]["xhttpSettings"]["path"]
                    self.assertEqual(query["path"], [path])
                    self.assertIn(path, (d / "Caddyfile").read_text())
                else:
                    self.assertEqual(query["support-x25519mlkem768"], ["1"])
                    self.assertEqual(len(query["pbk"][0]), 43)
                    self.assertEqual(query["encryption"][0], c["encryption"])
                    self.assertEqual(len(c["encryption"]) > 1000, mode.endswith("mlkem"))
                    self.assertEqual(out["settings"]["id"], u.username)
                    self.assertEqual(out["streamSettings"]["security"], "reality")
                    if mode.startswith("xhttp-"):
                        self.assertEqual(query["security"], ["reality"])
                        self.assertEqual(query["type"], ["xhttp"])
                        self.assertEqual(out["streamSettings"]["network"], "xhttp")
                        self.assertEqual(out["settings"]["flow"], "xtls-rprx-vision")
                        self.assertIn("x-padding-bytes", c["xhttp-opts"])
                        self.assertNotIn("reverse_proxy", (d / "Caddyfile").read_text())
                    else:
                        self.assertEqual(out["settings"]["flow"], "xtls-rprx-vision")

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

    def test_role_switch_confirms_subscription_revocation(self):
        m.promote(self.d)
        m.add_peer(d=self.d, uri=self.peer)
        self.mock(m, "choose", side_effect=["0", "1"])
        self.assertIs(m.switch(), m.BACK)
        self.assertEqual(m.records(self.d), [self.own, self.peer])
        self.mock(m, "verify_feed")
        self.mock(m, "warn")
        self.mock(m, "ok")
        m.switch()
        self.assertIsNone(m.feed(self.d))
        targets = {"mmw": "mmw.example.org", "komari": "komari.example.org"}
        with patch.object(m.apps, "prompt_domains", return_value=targets), \
                patch.object(m.apps, "check_domains"), patch.object(m.apps, "configure_primary") as panels:
            m.switch()
            panels.assert_called_once_with(targets)
        self.assertEqual(m.records(self.d), [self.own])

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
        self.mock(m, "recommend", return_value={"bbr3": "bbr3", "safe": True, "MemTotal": 1024, "MemAvailable": 256})
        self.mock(m, "root", self.d / "missing")
        install = self.mock(m, "install")
        choose = self.mock(m, "choose", side_effect=["1", "1", "1", "2", "4"])
        self.mock(
            m,
            "ask",
            side_effect=[
                "a.example.org",
                "mmw.example.org",
                "komari.example.org",
                "",  # listen port (default 443)
                "",  # display name
                "",  # relay host
                "",  # exit ss
                "n",  # tuning
                "b.example.org",
                "34567",  # hy2 listen port
                "40000-40199",  # hy2 hop range
                "🇺🇸美国-HY2",
                "198.51.100.45",
                "18443",
                "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@203.0.113.9:35000",
                "",  # no monitoring
            ],
        )
        with contextlib.redirect_stdout(io.StringIO()):
            m.wizard()
            install.assert_called_once_with("a.example.org", "x25519", True, port=443, panel_domains={
                "mmw": "mmw.example.org", "komari": "komari.example.org"})
            m.wizard()
            install.assert_called_with(
                "b.example.org",
                "hy2",
                False,
                port=34567,
                hop_range="40000-40199",
                name="🇺🇸美国-HY2",
                relay_host="198.51.100.45",
                relay_port=18443,
                exit_ss="ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206WVdKalpHVm1aMmhwYW10c2JXNXZjQT09@203.0.113.9:35000",
            )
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
        subprocess.check_call(["sh", "-n", str(BASE / "install.sh")])
        compile(m.tcp_script, "tcp.py", "exec")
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
            if k not in ("mlkem", "xhttp-x25519", "xhttp-mlkem")
        ]
        by_mode = {m.profile(c): c for c in cs}
        text = m.ruleset({2222}, cs)
        self.assertIn("table inet r4_guard", text)
        self.assertIn("policy drop", text)
        expected_tcp = sorted(
            {
                80,
                443,
                2222,
                by_mode["enc"]["port"],
                by_mode["ws-enc"]["port"],
                by_mode["ss2022"]["port"],
                by_mode["socks5"]["port"],
            }
        )
        expected_udp = sorted({by_mode["hy2"]["port"], by_mode["ss2022"]["port"]})
        self.assertIn("tcp dport { " + ", ".join(map(str, expected_tcp)) + " }", text)
        self.assertIn("udp dport { " + ", ".join(map(str, expected_udp)) + " }", text)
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
        p = c["port"]
        self.assertGreaterEqual(p, m.HIGH_PORT_MIN)
        self.assertIn(ib["listen"], ("::", "0.0.0.0"))
        self.assertEqual(ib["settings"]["auth"], "password")
        self.assertTrue(ib["settings"]["accounts"][0]["pass"])
        self.assertIn(str(p), m.ruleset({2222}, [c]))
        c["r4-source"] = "2001:db8::/64"
        rules = m.ruleset({2222}, [c])
        self.assertIn(f"ip6 saddr 2001:db8::/64 tcp dport {p} accept", rules)
        self.assertNotIn(f"443, {p}", rules)

    def test_add_delete_local(self):
        d = self.d
        m.promote(d)
        m.add_peer(d, self.peer)
        url = m.subscription(d)
        for key in ["XRAY_UNIT", "XRAY_LOG"]:
            f = d / key
            f.write_text("initial")
            self.mock(m, key, f)
        for f in ["reload_node", "summary", "verify_feed", "sync_firewall", "sync_hy2_hop"]:
            self.mock(m, f)
        self.mock(m.shutil, "chown")
        self.mock(
            m,
            "prepare_caddy",
            side_effect=lambda p, b: (p / "caddy.json").write_text("{}"),
        )
        m.change_protocol("x25519", None)
        self.assertEqual(m.records(d)[1:], [self.own, self.peer])
        # Second REALITY auto-uses alternate HTTPS port when 443 is busy.
        self.assertNotEqual(m.client(d)["port"], 443)
        m.change_protocol("ss2022", None)
        first_ss_port = m.client(d)["port"]
        m.change_protocol("ss2022", None)
        second_ss_port = m.client(d)["port"]
        self.assertNotEqual(first_ss_port, second_ss_port)
        self.assertEqual(m.peers_of(d), [self.peer])
        m.change_protocol(None, 0)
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

    def test_confirm_command_removed(self):
        self.assertFalse(hasattr(m, "confirm_guard"))
        self.assertFalse(hasattr(m, "pending"))
        with self.assertRaisesRegex(RuntimeError, "Unknown action"):
            m.action("confirm")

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
        self.mock(m, "netunit", location("/etc/init.d/r4-network"))
        self.mock(m, "Path", side_effect=location)
        self.mock(
            m.system, "path", side_effect=lambda name: location("/etc/init.d", name)
        )
        self.mock(m.system, "reload")
        self.mock(m, "ask", side_effect=AssertionError("Unexpected confirmation prompt"))
        self.mock(m, "forget")
        self.mock(m, "remove_user")
        self.mock(m.pwd, "getpwall", return_value=[])
        self.mock(m.grp, "getgrall", return_value=[])
        undo = self.mock(m, "disable_net")
        target = location("/usr/local/bin/r443")
        target.write_bytes((BASE / "r443").read_bytes())
        alias = target.with_name("r4")
        alias.symlink_to(target)
        keep = target.with_name("other")
        keep.touch()
        unrelated = target.with_name("r4-agent")
        unrelated.write_text("unmanaged")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            m.uninstall()
        undo.assert_called_once()
        self.assertFalse(target.exists() or node.exists() or alias.is_symlink())
        self.assertTrue(keep.exists())
        self.assertEqual(unrelated.read_text(), "unmanaged")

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

    def test_xhttp_stability_defaults(self):
        c, ib = m.make_pair("node.example.org", "xray", "xhttp")
        self.assertEqual(ib["streamSettings"]["xhttpSettings"]["mode"], "auto")
        self.assertEqual(c["xhttp-opts"]["mode"], "auto")
        self.assertEqual(c["alpn"], ["h2"])
        self.assertEqual(c["xhttp-opts"]["reuse-settings"]["h-keep-alive-period"], 30)
        sock = ib["streamSettings"]["sockopt"]
        self.assertEqual(sock["trustedXForwardedFor"], ["127.0.0.1", "::1"])
        self.assertTrue(sock["tcpNoDelay"])

        link = m.link_for(c)
        q = parse_qs(urlsplit(link).query)
        self.assertEqual(q["alpn"], ["h2"])
        self.assertEqual(q["mode"], ["auto"])
        self.assertEqual(json.loads(q["extra"][0])["xmux"]["hKeepAlivePeriod"], 30)

        out = self.d / "render"
        out.mkdir()
        m.render(out, "node.example.org", "xray", [(c, ib)])
        caddy = (out / "Caddyfile").read_text()
        self.assertIn("h2c://127.0.0.1:18443", caddy)
        self.assertIn("versions h2c 2", caddy)
        self.assertIn("flush_interval -1", caddy)
        xray_cfg = json.loads((out / "xray.json").read_text())
        self.assertEqual(xray_cfg["policy"]["levels"]["0"]["connIdle"], 300)

        buf = io.StringIO()
        buf.isatty = lambda: True
        with patch.object(m.sys, "stdout", buf), patch.dict(
            m.os.environ, {"TERM": "xterm-256color"}, clear=False
        ):
            m.os.environ.pop("NO_COLOR", None)
            self.assertIn("\033[1;37m", m.paint("ok", "nonexistent"))

    def test_mihomo_yaml_subscription_with_managed_peer_list(self):
        d = self.d / "mihomo"
        d.mkdir()
        # This fixture builds listeners independently, outside the wizard.
        # Assign disjoint ports so a random SS port cannot land in HY2's range.
        pairs = [
            m.make_pair("primary.example.org", "xray", "x25519"),
            m.make_pair("primary.example.org", "xray", "xhttp"),
            m.make_pair("primary.example.org", "xray", "hy2", port=31000, hop_range="32000-32199"),
            m.make_pair("primary.example.org", "xray", "enc", port=31001),
            m.make_pair("primary.example.org", "xray", "ss2022", port=31002),
            m.make_pair(
                "primary.example.org", "xray", "socks5", port=31003, source="203.0.113.0/24"
            ),
        ]
        m.render(d, "primary.example.org", "xray", pairs)
        (d / "caddy.json").write_text("{}")
        m.promote(d)

        # Verify SIP002 ss:// encoding for single share link.
        ss_client = next(c for c in m.clients(d) if m.profile(c) == "ss2022")
        ss_uri = m.link_for(ss_client)
        self.assertIsNone(urlsplit(ss_uri).password)

        # Add mixed secondary peer URIs including both SIP002 and plain ss://.
        sip002_user = (
            __import__("base64")
            .urlsafe_b64encode(b"2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA==")
            .decode()
            .rstrip("=")
        )
        peer_uris = [
            "vless://11111111-1111-1111-1111-111111111111@jp.example.org:443?encryption=none&security=reality&sni=jp.example.org&fp=chrome&pbk="
            + "C" * 43
            + "&sid=0123456789abcdef&type=tcp&flow=xtls-rprx-vision&support-x25519mlkem768=1#JP%20REALITY",
            "vless://22222222-2222-2222-2222-222222222222@sg.example.org:443?encryption=none&security=tls&sni=sg.example.org&fp=chrome&alpn=h2&type=xhttp&path=%2Ftransfer%2Fabc&host=sg.example.org&mode=auto&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%2C%22maxConnections%22%3A0%2C%22hKeepAlivePeriod%22%3A30%7D%7D#SG%20XHTTP",
            "hysteria2://hy-secret@us.example.org:443/?sni=us.example.org&insecure=0#US%20HY2",
            f"ss://{sip002_user}@hk.example.org:8388#HK%20SIP002",
            "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@tw.example.org:8388#TW%20Plain",
            "socks5://user1:pass1@la.example.org:1080#LA%20SOCKS5",
        ]
        for u in peer_uris:
            m.add_peer(d, u)

        sub_yaml = m.primary_file(d).read_text()
        self.assertTrue(m.override_file(d).is_file())
        self.assertIn("enhanced-mode: fake-ip", sub_yaml)
        self.assertIn("default-nameserver:", sub_yaml)
        self.assertIn("respect-rules: true", sub_yaml)
        self.assertIn("nameserver-policy:", sub_yaml)
        self.assertIn("proxy-server-nameserver:", sub_yaml)
        self.assertIn("rule-providers:", sub_yaml)
        self.assertIn("socks-port: 7891", sub_yaml)
        self.assertIn("name: ♻️ 自动选择", sub_yaml)
        self.assertIn('x-padding-bytes: "100-1000"', sub_yaml)
        self.assertIn("proxies:", sub_yaml)
        self.assertIn("proxy-groups:", sub_yaml)
        self.assertIn("rules:", sub_yaml)
        self.assertNotIn("r4-source", sub_yaml)
        self.assertNotIn("max-connections", sub_yaml)
        for expected in (
            "primary.example.org · REALITY",
            "primary.example.org · XHTTP",
            "primary.example.org · HY2",
            "primary.example.org · VLESS + ENC",
            "primary.example.org · SS2022",
            "primary.example.org · SOCKS5",
            "JP REALITY",
            "SG XHTTP",
            "US HY2",
            "HK SIP002",
            "TW Plain",
            "LA SOCKS5",
        ):
            self.assertIn(expected, sub_yaml)

        # Custom override with manual proxies merges into a single `proxies:` key and deduplicates names.
        custom_ov = """mode: rule
dns:
  enable: true
  nameserver-policy:
    +.custom.example:
    - https://223.5.5.5/dns-query
proxies:
- name: Manual Node
  type: socks5
  server: 198.51.100.1
  port: 1080
- name: JP REALITY
  type: socks5
  server: 198.51.100.2
  port: 1080
proxy-groups:
- name: PICK
  type: select
  proxies:
  - __ALL_PROXIES__
  - Manual Node
  - DIRECT
rules:
- DOMAIN-SUFFIX,custom.example,DIRECT
- MATCH,PICK
"""
        m.override_file(d).write_text(custom_ov, encoding="utf-8")
        m.sync_feed(d)
        merged_yaml = m.primary_file(d).read_text()
        self.assertEqual(merged_yaml.count("\nproxies:") + merged_yaml.startswith("proxies:"), 1)
        self.assertIn("+.custom.example:", merged_yaml)
        self.assertIn("Manual Node", merged_yaml)
        self.assertIn("JP REALITY (2)", merged_yaml)
        self.assertNotIn("__ALL_PROXIES__", merged_yaml)

        # Caddyfile serves YAML Content-Type.
        caddy = (d / "Caddyfile").read_text()
        self.assertIn('Content-Type "text/yaml; charset=utf-8"', caddy)

        # Verify duplicate names are deduplicated.
        dup_yaml = m.render_mihomo_yaml(
            [
                {"name": "Node", "type": "socks5", "server": "1.1.1.1", "port": 1080},
                {"name": "Node", "type": "socks5", "server": "1.1.1.2", "port": 1080},
            ]
        )
        self.assertIn("Node (2)", dup_yaml)

        # Empty proxy list produces valid YAML with `proxies: []`.
        empty_yaml = m.render_mihomo_yaml([])
        self.assertIn("proxies: []", empty_yaml)
        self.assertNotIn("__ALL_PROXIES__", empty_yaml)
        self.assertIn("tolerance: 50\n    proxies:\n      - DIRECT", empty_yaml)

        # A public file cannot become a private peer registry.
        m.peers_file(self.d).unlink(missing_ok=True)
        with self.assertRaises(RuntimeError):
            m.peers_of(self.d)

    def test_custom_protocol_name_and_rename_preserve_on_retarget(self):
        c, ib = m.make_pair(
            "sjc.example.org", "xray", "xhttp", name="🇺🇸美国-圣何塞"
        )
        self.assertEqual(c["name"], "🇺🇸美国-圣何塞")
        self.assertIn(
            "%F0%9F%87%BA%F0%9F%87%B8%E7%BE%8E%E5%9B%BD-%E5%9C%A3%E4%BD%95%E5%A1%9E",
            m.link_for(c),
        )
        m.retarget([(c, ib)], "sjc.example.org", "sjc2.example.org")
        self.assertEqual(c["name"], "🇺🇸美国-圣何塞")
        self.assertEqual(c["server"], "sjc2.example.org")

        d = self.d / "rename"
        d.mkdir()
        self.make(d, "xhttp")
        m.promote(d)
        self.mock(m, "root", d)
        m.rename_protocol(0, "日本-主力节点")
        self.assertEqual(m.client(d)["name"], "日本-主力节点")
        self.assertIn("日本-主力节点", m.primary_file(d).read_text())

    def test_protocol_frontend_relay_uri_and_subscription(self):
        c_enc, ib_enc = m.make_pair(
            "ix.example.org",
            "xray",
            "enc",
            name="🇭🇰香港-IX专线",
            relay_host="198.51.100.45",
            relay_port=18443,
        )
        self.assertGreaterEqual(ib_enc["port"], m.HIGH_PORT_MIN)
        self.assertLessEqual(ib_enc["port"], m.HIGH_PORT_MAX)
        self.assertEqual(m.outbound(c_enc)["settings"]["port"], ib_enc["port"])
        self.assertIn("@198.51.100.45:18443?", m.link_for(c_enc))
        ym_enc = m.render_mihomo_yaml([m.mihomo_proxy_from_client(c_enc)])
        self.assertIn('server: "198.51.100.45"', ym_enc)
        self.assertIn("port: 18443", ym_enc)
        self.assertNotIn("r4-relay-", ym_enc)

        c_x, _ = m.make_pair(
            "ix.example.org",
            "xray",
            "xhttp",
            relay_host="2001:db8::1",
            relay_port=18445,
        )
        u_x = m.link_for(c_x)
        self.assertIn("@[2001:db8::1]:18445?", u_x)
        self.assertIn("sni=ix.example.org", u_x)
        self.assertIn("host=ix.example.org", u_x)

        c_r, _ = m.make_pair(
            "ix.example.org",
            "xray",
            "x25519",
            relay_host="relay.example.org",
            relay_port=24566,
        )
        u_r = m.link_for(c_r)
        self.assertIn("@relay.example.org:24566?", u_r)
        self.assertIn("sni=ix.example.org", u_r)

        d = self.d / "relay-set"
        d.mkdir()
        self.make(d, "xhttp")
        m.promote(d)
        self.mock(m, "root", d)
        m.set_protocol_relay(0, "198.51.100.45", 18443)
        self.assertIn("@198.51.100.45:18443?", (d / "client.txt").read_text())
        self.assertIn('server: "198.51.100.45"', m.primary_file(d).read_text())
        m.set_protocol_relay(0, "")
        self.assertIn("@local.example.org:443?", (d / "client.txt").read_text())
        self.assertNotIn("198.51.100.45", m.primary_file(d).read_text())

    def test_locked_reentrant_and_not_held_during_security_prompt(self):
        import fcntl

        lock_path = self.d / "r443.lock"
        self.mock(m, "LOCK_FILE", lock_path)
        self.mock(m.system, "validate")
        self.mock(m, "_lock_depth", 0)

        with patch.object(m.os, "geteuid", return_value=0):
            with m.locked():
                with m.locked():
                    self.assertEqual(m._lock_depth, 2)
        self.assertEqual(m._lock_depth, 0)

        def check_unlocked(_title, _options):
            with open(lock_path, "a") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return "2"

        (self.d / "guard").mkdir(exist_ok=True)
        self.mock(m, "choose", side_effect=check_unlocked)
        self.mock(m, "security_dir")
        self.mock(m.system, "exists", return_value=False)
        self.mock(m.system, "reload")
        self.mock(m.system, "enabled", side_effect=[False, True])
        self.mock(m.system, "boot", return_value=["systemctl", "enable", "r4-guard.service"])
        self.mock(m.shutil, "which", return_value="/usr/sbin/nft")
        self.mock(m, "guard_unit", self.d / "r4-guard")
        self.mock(m, "node_ready", return_value=False)
        self.mock(m, "nft_apply")
        self.mock(m, "sub", return_value="")
        self.mock(m, "ssh_ports", return_value={22})
        self.mock(m, "ask", side_effect=AssertionError("Unexpected confirmation prompt"))
        with patch.object(m.os, "geteuid", return_value=0), patch.object(m.system, "validate"):
            m.security_menu()

    def test_landing_ss2022_routing_and_privacy(self):
        import base64

        sip002_user = (
            base64.urlsafe_b64encode(b"2022-blake3-aes-128-gcm:c2VjcmV0LWtleS0xMjM0NQ==")
            .decode()
            .rstrip("=")
        )
        p_enc = m.make_pair(
            "ix.example.org",
            "xray",
            "enc",
            port=2053,
            relay_host="198.51.100.10",
            relay_port=18443,
            exit_ss=f"ss://{sip002_user}@203.0.113.20:35000#JP-Exit",
        )
        p_socks = m.make_pair(
            "ix.example.org",
            "xray",
            "socks5",
            port=31080,
            source="198.51.100.0/24",
            exit_ss="ss://2022-blake3-aes-128-gcm:c2VjcmV0LWtleS0xMjM0NQ%3D%3D@[2001:db8::99]:35001",
        )
        p_vless = m.make_pair(
            "ix.example.org",
            "xray",
            "x25519",
            port=443,
            exit_ss=f"ss://{sip002_user}@exit.example.org:35002",
        )
        out = self.d / "landing"
        out.mkdir()
        m.render(out, "ix.example.org", "xray", [p_enc, p_socks, p_vless])
        xray_cfg = json.loads((out / "xray.json").read_text())
        out_by_tag = {o["tag"]: o for o in xray_cfg["outbounds"]}
        self.assertEqual(out_by_tag["exit-enc-2053"]["protocol"], "shadowsocks")
        self.assertEqual(out_by_tag["exit-enc-2053"]["settings"]["address"], "203.0.113.20")
        self.assertEqual(out_by_tag["exit-enc-2053"]["settings"]["port"], 35000)
        self.assertEqual(out_by_tag["exit-socks5-31080"]["settings"]["address"], "2001:db8::99")
        self.assertEqual(out_by_tag["exit-x25519"]["settings"]["address"], "exit.example.org")
        rules = xray_cfg["routing"]["rules"]
        self.assertIn({"inboundTag": ["enc-2053"], "outboundTag": "exit-enc-2053"}, rules)
        self.assertIn(
            {
                "inboundTag": ["socks5-31080"],
                "source": ["127.0.0.1/32", "::1/128", "198.51.100.0/24"],
                "outboundTag": "exit-socks5-31080",
            },
            rules,
        )
        self.assertIn({"inboundTag": ["socks5-31080"], "outboundTag": "deny"}, rules)

        # Ensure r4-exit-ss is never leaked into client links or Mihomo YAML.
        sub_yaml = m.render_mihomo_yaml(
            [m.mihomo_proxy_from_client(c) for c in m.clients(out)]
        )
        self.assertNotIn("r4-exit-ss", sub_yaml)
        self.assertNotIn("203.0.113.20", sub_yaml)
        self.assertNotIn("2001:db8::99", sub_yaml)
        self.assertNotIn("exit.example.org", sub_yaml)
        self.assertNotIn("203.0.113.20", (out / "client.txt").read_text())

        # Facts displays sanitized landing target without leaking credentials.
        buf = io.StringIO()
        with (
            patch.object(m, "root", out),
            patch.object(
                m.shutil, "get_terminal_size", return_value=os.terminal_size((160, 24))
            ),
            contextlib.redirect_stdout(buf),
        ):
            m.facts(out)
        flat = "".join(
            ch for ch in buf.getvalue() if ch not in "│┌┐└┘├┤┬┴─ \n"
        )
        self.assertIn("SS2022", flat)
        self.assertIn("203.0.113.20:35000", flat)
        self.assertIn("[2001:db8::99]:35001", flat)
        self.assertIn("exit.example.org:35002", flat)
        self.assertNotIn("c2VjcmV0", flat)

        # set_protocol_exit sets and clears cleanly.
        self.mock(m, "root", out)
        (out / "xray").touch()
        (out / "caddy").touch()
        self.mock(m, "XRAY_LOG", out / "log").touch()
        self.mock(m, "XRAY_UNIT", out / "unit").touch()
        self.mock(m, "netunit", out / "queue")
        self.mock(m, "prepare_caddy", side_effect=lambda d, b: (d / "caddy.json").write_text("{}"))
        self.mock(m.shutil, "chown")
        self.mock(m, "reload_node")
        self.mock(m, "preflight")
        self.mock(m.grp, "getgrgid", return_value=SimpleNamespace(gr_name="r443x"))
        m.set_protocol_exit(0, "")
        self.assertNotIn("r4-exit-ss", m.clients(out)[0])
        m.set_protocol_exit(0, f"ss://{sip002_user}@203.0.113.55:35555")
        updated_cfg = json.loads((out / "xray.json").read_text())
        updated_out = {o["tag"]: o for o in updated_cfg["outbounds"]}["exit-enc-2053"]
        self.assertEqual(updated_out["settings"]["address"], "203.0.113.55")
        self.assertEqual(updated_out["settings"]["port"], 35555)

    def test_vless_auto_https_port_and_multi_instance(self):
        p1 = m.make_pair("multi.example.org", "xray", "x25519", port=443)
        p2 = m.make_pair("multi.example.org", "xray", "x25519", port=2053)
        p3 = m.make_pair("multi.example.org", "xray", "xhttp", port=2083)
        p4 = m.make_pair("multi.example.org", "xray", "enc", port=2087)
        self.assertTrue(m.has_reality_443([p1[0], p2[0], p3[0], p4[0]]))
        self.assertFalse(m.needs_cert([p1[0], p2[0], p3[0], p4[0]]))
        self.assertEqual(m.xray_user([p1[0], p2[0], p3[0], p4[0]]), "r443x")
        self.assertEqual(p3[1]["streamSettings"]["security"], "none")
        self.assertEqual(p3[1]["listen"], "127.0.0.1")
        self.assertTrue(p3[0]["tls"])
        out = self.d / "multi"
        out.mkdir()
        m.render(out, "multi.example.org", "xray", [p1, p2, p3, p4])
        cfg = json.loads((out / "xray.json").read_text())
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        self.assertEqual(len(tags), len(set(tags)))
        self.assertEqual(tags, ["x25519", "x25519-2053", "xhttp-2083", "enc-2087"])
        # High-port TLS belongs to Caddy and exposes only its own XHTTP path.
        source = (out / "Caddyfile").read_text()
        main, high = source.split("https://multi.example.org:2083 {")
        self.assertNotIn("reverse_proxy", main)
        self.assertIn("h2c://127.0.0.1:18443", high)
        self.assertIn("respond 404", high)
        self.assertNotIn("file_server", high)
        self.assertEqual(m.pairs(out)[2][0], p3[0])
        retargeted = m.retarget([p1, p2, p3, p4], "multi.example.org", "new.example.org")
        self.assertNotIn("tlsSettings", retargeted[2][1]["streamSettings"])
        self.assertEqual(retargeted[2][1]["streamSettings"]["xhttpSettings"]["host"], "new.example.org")

        # protocol_options auto-picks next HTTPS port when 443 is already taken by VLESS.
        self.mock(m, "port_is_free", return_value=True)
        self.mock(m, "ask", return_value="")
        opts = m.protocol_options("x25519", existing=[p1[0]])
        self.assertEqual(opts["port"], 2053)
        opts2 = m.protocol_options("xhttp", existing=[p1[0], p2[0]])
        self.assertEqual(opts2["port"], 2083)

    def test_hy2_port_hopping_and_high_random_ports(self):
        c, ib = m.make_pair("hop.example.org", "xray", "hy2")
        self.assertGreaterEqual(c["port"], m.HIGH_PORT_MIN)
        self.assertLessEqual(c["port"], m.HIGH_PORT_MAX)
        self.assertNotEqual(c["port"], 443)
        self.assertRegex(c["ports"], r"^\d+-\d+$")
        a, b = map(int, c["ports"].split("-"))
        self.assertEqual(b - a + 1, m.HOP_SPAN)
        self.assertFalse(a <= c["port"] <= b)
        self.assertIn(f"&mport={c['ports']}", m.link_for(c))
        ym = m.render_mihomo_yaml([m.mihomo_proxy_from_client(c)])
        self.assertIn(f'ports: "{c["ports"]}"', ym)

        nft = m.hy2_hop_ruleset([c])
        self.assertIn("table inet r4_hy2_hop", nft)
        self.assertIn(
            f'iifname != "lo" udp dport {c["ports"]} redirect to :{c["port"]}', nft
        )

        # Relay strips mport / ports so clients do not hop against a single-port front-end.
        c_rel, _ = m.make_pair(
            "hop.example.org",
            "xray",
            "hy2",
            port=34567,
            hop_range="40000-40199",
            relay_host="198.51.100.45",
            relay_port=34567,
        )
        self.assertNotIn("mport=", m.link_for(c_rel))
        ym_rel = m.render_mihomo_yaml([m.mihomo_proxy_from_client(c_rel)])
        self.assertNotIn("ports:", ym_rel)

        # Validation rejects invalid hop ranges and ranges containing the listen port.
        self.assertEqual(m.parse_hop_range("-"), "")
        with self.assertRaises(RuntimeError):
            m.parse_hop_range("30000-30100", listen_port=30050)
        with self.assertRaises(RuntimeError):
            m.parse_hop_range("8400-8500")
        with self.assertRaises(RuntimeError):
            m.parse_hop_range("30000-50000")

    def test_realm_interactive_same_port_no_confirm(self):
        self.mock(m, "LOCK_FILE", self.d / "r443.lock")
        self.mock(m, "_lock_depth", 0)
        self.mock(m, "relay_records", return_value=[])
        self.mock(m, "feed", return_value=None)
        self.mock(m, "choose", side_effect=["1", "3"])
        self.mock(m, "ask", side_effect=["198.51.100.10", "2053"])
        enter = self.mock(m, "enter_relay")
        with patch.object(m.os, "geteuid", return_value=0), patch.object(m.system, "validate"):
            m.relay_menu()
        enter.assert_called_once_with(
            [{"host": "198.51.100.10", "remote": 2053, "port": 2053, "tcp": True, "udp": True}]
        )

    def test_xhttp_reality_enc_and_dual_vless(self):
        # 1. XHTTP + REALITY + ENC alone on 443 steals own Caddy site cert on 127.0.0.1:8443.
        d1 = self.d / "xr443"
        d1.mkdir()
        p_xr443 = m.make_pair("site.example.org", "xray", "xhttp-x25519", port=443)
        m.render(d1, "site.example.org", "xray", [p_xr443])
        self.assertTrue(m.has_reality_443([p_xr443[0]]))
        self.assertFalse(m.needs_cert([p_xr443[0]]))
        self.assertEqual(m.xray_user([p_xr443[0]]), "r443x")
        caddy1 = (d1 / "Caddyfile").read_text()
        self.assertIn("https://site.example.org:8443", caddy1)
        self.assertNotIn("reverse_proxy", caddy1)
        cfg1 = json.loads((d1 / "xray.json").read_text())
        self.assertEqual(cfg1["inbounds"][0]["streamSettings"]["security"], "reality")
        self.assertEqual(cfg1["inbounds"][0]["streamSettings"]["network"], "xhttp")
        self.assertEqual(
            cfg1["inbounds"][0]["streamSettings"]["realitySettings"]["target"],
            "127.0.0.1:8443",
        )
        self.assertEqual(cfg1["inbounds"][0]["settings"]["clients"][0]["flow"], "xtls-rprx-vision")

        # URI round-trip to Mihomo preserves XHTTP + REALITY + ENC fields.
        uri = m.link_for(p_xr443[0])
        parsed_mihomo = m.uri_to_mihomo(uri)
        self.assertEqual(parsed_mihomo["network"], "xhttp")
        self.assertTrue(parsed_mihomo["tls"])
        self.assertEqual(parsed_mihomo["reality-opts"]["public-key"], "B" * 43)
        self.assertEqual(parsed_mihomo["encryption"], p_xr443[0]["encryption"])

        # Domain retarget updates xhttp-opts.host & xhttpSettings.host on XHTTP+REALITY too.
        retargeted = m.retarget([p_xr443], "site.example.org", "new.example.org")[0]
        self.assertEqual(retargeted[0]["xhttp-opts"]["host"], "new.example.org")
        self.assertEqual(
            retargeted[1]["streamSettings"]["xhttpSettings"]["host"], "new.example.org"
        )

        # 2. TCP + REALITY on 443 and XHTTP + REALITY on auto 2053 coexist cleanly.
        p_tcp = m.make_pair("site.example.org", "xray", "x25519", port=443)
        self.mock(m, "port_is_free", return_value=True)
        self.mock(m, "ask", return_value="")
        opts = m.protocol_options("xhttp-x25519", existing=[p_tcp[0]])
        self.assertEqual(opts["port"], 2053)
        p_xhttp_2053 = m.make_pair("site.example.org", "xray", "xhttp-mlkem", port=opts["port"])
        d2 = self.d / "dual-reality"
        d2.mkdir()
        m.render(d2, "site.example.org", "xray", [p_tcp, p_xhttp_2053])
        cfg2 = json.loads((d2 / "xray.json").read_text())
        self.assertEqual([ib["tag"] for ib in cfg2["inbounds"]], ["x25519", "xhttp-mlkem-2053"])

        # 3. XHTTP + REALITY on 2053 when nothing occupies 443 targets Caddy on 127.0.0.1:443.
        d3 = self.d / "xr2053"
        d3.mkdir()
        p_only_2053 = m.make_pair("site.example.org", "xray", "xhttp-x25519", port=2053)
        m.render(d3, "site.example.org", "xray", [p_only_2053])
        self.assertFalse(m.has_reality_443([p_only_2053[0]]))
        cfg3 = json.loads((d3 / "xray.json").read_text())
        self.assertEqual(
            cfg3["inbounds"][0]["streamSettings"]["realitySettings"]["target"],
            "127.0.0.1:443",
        )
        self.assertNotIn("https://site.example.org:8443", (d3 / "Caddyfile").read_text())

        # 4. select_protocol offers VLESS TCP+REALITY+ENC, VLESS XHTTP+REALITY+ENC, VLESS ENC over TCP or WS, HY2, SS2022 and SOCKS5.
        with patch.object(m, "choose", side_effect=["2", "1"]) as ch:
            self.assertEqual(m.select_protocol(), "xhttp-x25519")
            menu_opts = ch.call_args_list[0].args[1]
            joined = " ".join(menu_opts.values()).lower()
            self.assertIn("enc + ws + vision", joined)
            self.assertNotIn("+ tls", joined)
            self.assertEqual(set(menu_opts), {"1", "2", "3", "4", "5", "6", "7", "0"})
        with patch.object(m, "choose", side_effect=["2", "2"]):
            self.assertEqual(m.select_protocol(), "xhttp-mlkem")
        with patch.object(m, "choose", side_effect=["3"]):
            self.assertEqual(m.select_protocol(), "enc")
        with patch.object(m, "choose", side_effect=["4"]):
            self.assertEqual(m.select_protocol(), "hy2")
        with patch.object(m, "choose", side_effect=["5"]):
            self.assertEqual(m.select_protocol(), "ss2022")
        with patch.object(m, "choose", side_effect=["6"]):
            self.assertEqual(m.select_protocol(), "socks5")
        with patch.object(m, "choose", side_effect=["7"]):
            self.assertEqual(m.select_protocol(), "ws-enc")

    def test_domainless_secondary_ss2022_and_socks5(self):
        # 1. generate/render with web=False works with public IPv4 or IPv6, skipping Caddy/www/subscriptions.
        d_ip = self.d / "ip-ss"
        d_ip.mkdir()
        m.generate(d_ip, "203.0.113.10", "xray", "ss2022", port=35555, web=False)
        self.assertFalse((d_ip / "Caddyfile").exists())
        self.assertFalse((d_ip / "caddy.json").exists())
        self.assertFalse((d_ip / "www").exists())
        self.assertFalse((d_ip / "subscriptions").exists())
        self.assertFalse(m.web_enabled(d_ip))
        self.assertEqual(m.node_units(d_ip), ["r443-xray"])
        self.assertEqual(m.domain_of(d_ip), "203.0.113.10")
        uri = m.local_links(d_ip)[0]
        self.assertTrue(uri.startswith("ss://"))
        self.assertIn("@203.0.113.10:35555#", uri)

        # IPv6 endpoint without domain
        d_v6 = self.d / "ip6-socks"
        d_v6.mkdir()
        m.generate(
            d_v6,
            "2001:db8::42",
            "xray",
            "socks5",
            port=36666,
            source="198.51.100.0/24",
            web=False,
        )
        uri6 = m.local_links(d_v6)[0]
        self.assertIn("@[2001:db8::42]:36666#", uri6)

        # Firewall ruleset for IP-only SS2022/SOCKS5 does not open ports 80 or 443.
        rules = m.ruleset({2222}, m.clients(d_ip))
        self.assertIn("tcp dport { 2222, 35555 }", rules)
        self.assertIn("udp dport { 35555 }", rules)
        self.assertNotIn("80", rules)
        self.assertNotIn("443", rules)

        # 2. facts() shows Address instead of https:// Website when web is disabled.
        buf = io.StringIO()
        with (
            patch.object(m, "root", d_ip),
            patch.object(m, "guard", self.d / "guard"),
            patch.object(m.shutil, "which", return_value=None),
            contextlib.redirect_stdout(buf),
        ):
            m.facts(d_ip)
        self.assertIn("Address", buf.getvalue())
        self.assertIn("203.0.113.10", buf.getvalue())
        self.assertNotIn("https://203.0.113.10", buf.getvalue())

        # Secondary NAT/IX VLESS + TCP + ENC also runs domainless and allows NAT ports like 18443/18445.
        d_nat = self.d / "nat-enc"
        d_nat.mkdir()
        p_nat1 = m.make_pair(
            "203.0.113.88",
            "xray",
            "enc",
            port=18443,
            relay_host="198.51.100.45",
            relay_port=18443,
            exit_ss="ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@203.0.113.99:35000",
        )
        p_nat2 = m.make_pair("203.0.113.88", "xray", "enc", port=18445)
        m.render(d_nat, "203.0.113.88", "xray", [p_nat1, p_nat2], web=False)
        self.assertFalse(m.web_enabled(d_nat))
        self.assertEqual(m.node_units(d_nat), ["r443-xray"])
        self.assertIn("@198.51.100.45:18443?", m.local_links(d_nat)[0])
        nat_rules = m.ruleset({2222}, m.clients(d_nat))
        self.assertIn("tcp dport { 2222, 18443, 18445 }", nat_rules)
        self.assertNotIn(" 80,", nat_rules)
        self.assertNotIn(" 443,", nat_rules)

        # 3. Secondary wizard auto-detects public IP and skips domain + port 80/443 warnings.
        self.mock(m, "root", self.d / "missing-ip")
        install = self.mock(m, "install")
        self.mock(m, "detect_public_ip", return_value="203.0.113.77")
        choose = self.mock(m, "choose", side_effect=["2", "5"])  # Secondary, SS2022
        self.mock(
            m,
            "ask",
            side_effect=[
                "",  # accept auto-detected IP 203.0.113.77
                "38888",  # listen port
                "JP-SS",  # display name
                "",  # front-end relay
                "",  # landing ss
                "",  # no monitoring
                "",  # skip tuning
            ],
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            m.wizard()
        self.assertEqual(choose.call_count, 2)
        self.assertIn("No domain or port 80/443 required", out.getvalue())
        install.assert_called_once_with(
            "203.0.113.77", "ss2022", False, port=38888, name="JP-SS"
        )

        # Secondary + VLESS TCP+ENC (NAT / IX) skips domain & 80/443 too.
        self.mock(m, "choose", side_effect=["2", "3"])
        self.mock(
            m,
            "ask",
            side_effect=[
                "",  # accept auto-detected IP
                "18445",  # NAT high port
                "HK-IX",
                "198.51.100.45",
                "18445",
                "",
                "",  # no monitoring
                "",
            ],
        )
        with contextlib.redirect_stdout(io.StringIO()):
            m.wizard()
        install.assert_called_with(
            "203.0.113.77",
            "enc",
            False,
            port=18445,
            name="HK-IX",
            relay_host="198.51.100.45",
            relay_port=18445,
        )

        # Primary + SS2022 still requires a domain (for HTTPS subscription URL).
        self.mock(m, "choose", side_effect=["1", "5"])
        self.mock(
            m,
            "ask",
            side_effect=[
                "sub.example.org",
                "mmw.example.org",
                "komari.example.org",
                "39999",
                "",
                "",
                "",
                "",
            ],
        )
        with contextlib.redirect_stdout(io.StringIO()):
            m.wizard()
        install.assert_called_with("sub.example.org", "ss2022", True, port=39999, panel_domains={
            "mmw": "mmw.example.org", "komari": "komari.example.org"})

        # 4. Promoting an IP-only node or adding VLESS/HY2 prompts for a domain cleanly.
        self.mock(m, "root", d_ip)
        self.mock(m, "LOCK_FILE", self.d / "r443.lock")
        self.mock(m, "_lock_depth", 0)
        chg = self.mock(m, "change_protocol")
        self.mock(m, "promote")
        self.mock(m, "verify_feed")
        self.mock(m, "ask", return_value="prom.example.org")
        targets = {"mmw": "mmw.example.org", "komari": "komari.example.org"}
        with patch.object(m.apps, "prompt_domains", return_value=targets), \
                patch.object(m.apps, "check_domains"), patch.object(m.apps, "configure_primary") as panels:
            m.switch()
            panels.assert_called_once_with(targets)
        chg.assert_called_once_with(None, None, new_domain="prom.example.org", force_web=True)

        chg.reset_mock()
        orig_clients = m.clients(d_ip)
        self.mock(m, "clients", return_value=orig_clients)
        self.mock(m, "choose", side_effect=["1", "1", "1"])  # Add -> TCP+REALITY -> X25519
        self.mock(m, "check_dns", return_value=["203.0.113.10"])
        self.mock(m, "ask", side_effect=["vless.example.org", "443", "", "", ""])
        with (
            patch.object(m.os, "geteuid", return_value=0),
            patch.object(m.system, "validate"),
        ):
            m.protocol_menu()
        chg.assert_called_once_with(
            "x25519", None, new_domain="vless.example.org", port=443
        )

        # 5. action("check") and action("tune-fq") work on IP-only nodes without requiring a domain.
        gates_mock = self.mock(m, "gates")
        opt_mock = self.mock(m, "optimize")
        self.mock(m.system, "enabled", return_value=True)
        m.action("check")
        gates_mock.assert_called_with("203.0.113.10")
        m.action("tune-fq")
        opt_mock.assert_called_once_with("fq")



