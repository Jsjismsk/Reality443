"""Regression coverage for upgrades, recommendations and privacy boundaries."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch
from urllib.parse import parse_qs, urlsplit

from src import manager as m
from src import network

BASE = Path(__file__).resolve().parents[1]


class Audit(unittest.TestCase):
    def setUp(self):
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        self.d = Path(st.enter_context(tempfile.TemporaryDirectory()))
        self.out = st.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock = lambda *a, **kw: st.enter_context(patch.object(*a, **kw))
        for name, val in (
            ("root", self.d), ("guard", self.d / "guard"),
            ("relay", self.d / "relay"), ("language", "en"), ("cmd", "menu"),
        ):
            self.mock(m, name, val)
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m, "ss_binary_ok", return_value=True)  # No release downloads in unit fixtures.
        self.mock(m, "sub", return_value="")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "ensure_sub_watcher")
        self.mock(m, "remove_sub_watcher")
        self.mock(m.system, "exists", return_value=False)
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected system command"))

    def site(self):
        m.generate(self.d, "site.example.org", "xray", "xhttp", port=443)

    def test_private_by_default_even_on_tty(self):
        self.site()
        m.promote(self.d)
        self.out.isatty = lambda: True
        m.summary(self.d, True)
        self.assertNotIn(m.client(self.d)["uuid"], self.out.getvalue())
        self.assertNotIn(m.primary_file(self.d).name, self.out.getvalue())
        self.assertIn("r4 link", self.out.getvalue())

    def test_busy_site_fails_before_collecting_credentials(self):
        self.mock(m, "root", self.d / "new")
        self.mock(m, "choose", side_effect=["1", "1", "1"])
        self.mock(m, "check_port", side_effect=[None, RuntimeError("busy")])
        self.mock(m, "ask", side_effect=AssertionError("Unexpected prompt"))
        with self.assertRaisesRegex(RuntimeError, "busy"):
            m.wizard()

    def test_ip_detection_without_third_party_queries(self):
        self.mock(m.socket, "socket", side_effect=OSError)
        self.mock(m.urllib.request, "urlopen", side_effect=AssertionError("HTTP lookup"))
        self.assertEqual(m.detect_public_ip(), "")

    def test_redacted_diagnostics(self):
        path = self.d / "log"
        path.write_text(json.dumps({
            "ts": m.time.time(), "level": "error",
            "error": "site.example.org 192.0.2.99 /sub-token user@example.org secret",
        }))
        self.assertEqual(m.tailerror(path), "Check the private Caddy log on the server.")
        self.site()
        self.mock(m, "check_dns", return_value=["192.0.2.99", "2001:db8::1"])
        self.mock(m, "check_h2")
        self.mock(m, "check_redirect")
        self.mock(m, "page", return_value="OK")
        self.mock(m, "tailerror", return_value="")
        self.mock(m, "tcp")
        m.sp.run.side_effect = None
        m.diagnose()
        for value in ("site.example.org", "192.0.2.99", "2001:db8::1"):
            self.assertNotIn(value, self.out.getvalue())

    def test_xhttp_settings_survive_both_exports_and_test_client(self):
        self.site()
        c = m.client(self.d)
        link = m.link_for(c)
        extra = json.loads(parse_qs(urlsplit(link).query)["extra"][0])
        self.assertEqual(extra["xPaddingBytes"], c["xhttp-opts"]["x-padding-bytes"])
        self.assertEqual(extra, m.outbound(c)["streamSettings"]["xhttpSettings"]["extra"])
        self.assertEqual(m.uri_to_mihomo(link)["xhttp-opts"], c["xhttp-opts"])
        m.set_protocol_relay(0, "relay.example.org", 34567)
        self.mock(m, "check_dns", return_value=["192.0.2.1"])
        test = urlsplit(m.ip_test_link(self.d))
        self.assertEqual((test.hostname, test.port), ("192.0.2.1", 443))

    def test_all_reality_ports_and_landing_failures_are_checked(self):
        self.site()
        self.mock(m, "clients", return_value=[
            dict(type="vless", port=port, name="node", tls=True, **{"r4-exit-ss": "sample"})
            for port in [443, 2053, 2083]
        ])
        redirect = self.mock(m, "check_redirect")
        check_h2 = self.mock(m, "check_h2")
        self.mock(m, "waitweb")
        self.mock(m, "verify_proxy", side_effect=RuntimeError("unavailable"))
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            m.gates("site.example.org")
        redirect.assert_called_once_with("site.example.org")
        self.assertEqual(check_h2.call_args_list, [
            call("site.example.org", p) for p in [443, 2053, 2083, 8443]
        ])

    def test_ip_node_exit_can_change_and_roll_back(self):
        m.generate(self.d, "192.0.2.2", "xray", "ss2022", port=25000, web=False)
        link = m.local_links(self.d)
        (self.d / "xray").touch()
        self.mock(m, "XRAY_LOG", self.d / "log").touch()
        self.mock(m, "XRAY_UNIT", self.d / "unit").touch()
        self.mock(m, "netunit", self.d / "queue")
        self.mock(m, "sync_firewall")
        self.mock(m, "sync_hy2_hop")
        self.mock(m, "check_port")
        self.mock(m.shutil, "chown")
        self.mock(m.os, "chown")
        reload_node = self.mock(m, "reload_node")
        m.set_protocol_exit(0, link[0].replace("192.0.2.2", "192.0.2.3"))
        self.assertFalse(m.web_enabled(self.d))
        self.assertEqual(m.local_links(self.d), link)
        with self.assertRaises(RuntimeError):
            m.main(["webroot"])
        before = {p: p.read_bytes() for p in self.d.iterdir()}
        reload_node.side_effect = [RuntimeError("failed"), None]
        with self.assertRaisesRegex(RuntimeError, "failed"):
            m.set_protocol_exit(0, "")
        self.assertEqual({p: p.read_bytes() for p in self.d.iterdir()}, before)
        self.assertIn("previous", reload_node.call_args.kwargs)

    def test_ss2022_rejects_wrong_method_or_key(self):
        for info in ["none:dummy", "2022-blake3-aes-128-gcm:c2VjcmV0",
                     "2022-blake3-aes-256-gcm:YWJjZGVmZ2hpamtsbW5vcA=="]:
            with self.assertRaises(RuntimeError):
                m.parse_exit_ss("ss://" + info + "@example.org:32000")

    def test_stored_and_interactive_hopping_share_the_same_limit(self):
        with self.assertRaises(RuntimeError):
            m.parse_hop_range("20000-30000")
        with self.assertRaises(RuntimeError):
            m._hop_bounds("20000-30000")
        self.assertEqual(m._hop_bounds("20000-29999"), (20000, 29999))

    def test_failed_promotion_revokes_new_url(self):
        self.site()
        self.mock(m, "verify_feed", side_effect=RuntimeError("failed"))
        self.mock(m.apps, "prompt_domains", return_value={"mmw": "lists.example.org", "komari": "stats.example.org"})
        self.mock(m, "check_dns")
        with self.assertRaisesRegex(RuntimeError, "failed"):
            m.switch()
        self.assertIsNone(m.feed(self.d))

    def test_failed_export_restores_both_client_files(self):
        self.site()
        m.promote(self.d)
        before = {p: p.read_bytes() for p in self.d.rglob("*") if p.is_file()}
        self.mock(m, "publish", side_effect=OSError("disk full"))
        with self.assertRaises(OSError):
            m.rename_protocol(0, "New")
        with self.assertRaises(OSError):
            m.set_protocol_relay(0, "relay.example.org", 35421)
        self.assertEqual({p: p.read_bytes() for p in self.d.rglob("*") if p.is_file()}, before)

    def test_recommendations_use_bdp_memory_and_queue(self):
        mib = 1024**2
        info = dict(safe=True, bbr3="bbr3", tcp_rmem=6*mib, tcp_wmem=4*mib,
                    MemAvailable=128, MemTotal=512, loaded=["cake", "fq"])
        for bdp, expected in ((None, ""), (mib, ""), (8*mib, "cake"),
                              (8*mib+1, "fq"), (32*mib, "fq"), (33*mib, "")):
            self.assertEqual(m.tuning_advice(info, bdp)[0], expected)
        for limit in [dict(safe=False), dict(bbr3=""), dict(loaded=[]), dict(managed=True),
                      dict(MemTotal=511), dict(MemAvailable=127)]:
            self.assertEqual(m.tuning_advice({**info, **limit}, 10*mib)[0], "")
        m.sub.return_value = json.dumps(info)
        m.recommend(["1000", "100"])
        self.assertIn("11.92 MiB", self.out.getvalue())
        self.assertIn("r4 tcp-plan-fq", self.out.getvalue())
        with self.assertRaises(RuntimeError):
            m.recommend(["-1", "2"])

    def test_probe_is_read_only(self):
        self.mock(network, "state", self.d / "untouched")
        self.mock(network, "read", side_effect=lambda p: {
            network.QD: "fq", "/proc/meminfo": "MemTotal: 524288 kB",
            "/proc/sys/net/ipv4/tcp_available_congestion_control": "bbr cubic"
        }.get(p, ""))
        self.mock(network.shutil, "which", return_value="tc")
        self.mock(network, "devname", return_value="test")
        self.mock(network, "root_queue", return_value={"kind": "fq", "handle": "0:"})
        self.assertTrue(network.tuning_snapshot()["safe"])
        self.assertFalse(network.state.exists())

    def test_nft_service_matches_trusted_paths_only(self):
        unit = self.d / "unit"
        expected = "ExecStart=/usr/sbin/nft -f file\nExecStop=-/usr/sbin/nft delete table"
        unit.write_text(expected.replace("/usr/sbin", "/sbin"))
        self.assertTrue(m.managed_nft_unit(unit, expected))
        unit.write_text(expected.replace("/usr/sbin", "/tmp"))
        self.assertFalse(m.managed_nft_unit(unit, expected))
        link = self.d / "link"
        link.symlink_to(unit)
        self.assertFalse(m.managed_nft_unit(link, unit.read_text()))

    def test_openrc_binary_permissions(self):
        binary = self.d / "binary"
        binary.touch()
        self.mock(m.shutil, "chown")
        m.restrict_openrc_binary(binary, "r443x", False)
        m.sub.assert_not_called()
        self.assertEqual(binary.stat().st_mode & 0o777, 0o750)
        m.restrict_openrc_binary(binary, "r443web")
        m.sub.assert_called_once_with(["setcap", "cap_net_bind_service=+ep", binary])


class Bootstrap(unittest.TestCase):
    def test_upgrade_restores_previous_manager_on_late_failure(self):
        # Use the actual installer tail, local files and synthetic restorecon.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            target = d / "r443"
            target.write_bytes(b"previous")
            src = d / "release"
            src.mkdir()
            shutil.copyfile(BASE / "r443", src / "r443")
            script = (BASE / "install.sh").read_text()
            header = script[:script.index('[ "$(id -u)"')]
            tail = script[script.index('stage='):]
            program = (header + tail).replace("/usr/local/bin", str(d)).replace("/usr/bin/python3", sys.executable)
            (src / "install.sh").write_text(program)
            for exe, body in {
                "restorecon": 'exit "$FAIL"',
                "sha256sum": 'exec "' + sys.executable + '" -I -c \'import sys,hashlib; h,p=sys.stdin.read().split();sys.exit(hashlib.sha256(open(p,"rb").read()).hexdigest()!=h)\'',
            }.items():
                (d / exe).write_text("#!/bin/sh\n" + body + "\n")
                (d / exe).chmod(0o700)
            for failure in (1, 0):
                result = subprocess.run(
                    ["sh", src / "install.sh", "--menu-only", "--local"], stdin=subprocess.DEVNULL,
                    capture_output=True, env={"FAIL": str(failure), "PATH": str(d) + ":/usr/bin:/bin"},
                )
                self.assertEqual(result.returncode, failure, result.stderr)
                self.assertEqual(target.read_bytes(), b"previous" if failure else (BASE / "r443").read_bytes())
                self.assertEqual((d / "r4").is_symlink(), not failure)
                self.assertFalse(list(d.glob(".r443.*")))
