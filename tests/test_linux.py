import ast
import contextlib
import io
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from src import manager as m
from src.linux import Linux
from src.tune_store import TUNE_SERVICE, TUNE_OPENRC

BASE = Path(__file__).resolve().parents[1]


class PlatformTests(unittest.TestCase):
    def test_distribution_table(self):
        for name, installer, init, tc, accounts in [
            ("alpine", "apk", "rc-service", "iproute2-tc", "adduser"),
            ("debian", "apt-get", "systemctl", "iproute2", "useradd"),
            ("ubuntu", "apt-get", "systemctl", "iproute2", "useradd"),
            ("rocky", "dnf", "systemctl", "iproute-tc", "useradd"),
            ("almalinux", "dnf", "systemctl", "iproute-tc", "useradd"),
            ("fedora", "dnf", "systemctl", "iproute-tc", "useradd"),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                release = Path(d, "os-release")
                release.write_text(f'NAME="Test"\nID="{name}"\n')
                sys = Linux.detect(release)
                self.assertEqual(sys.id, name)
                self.assertEqual(sys.user("sample")[0], accounts)
                self.assertIn(tc, sys.package_commands("tc")[-1])
                for component in ("guard", "caps", "tc", "ban"):
                    self.assertEqual(sys.package_commands(component)[-1][0], installer)
                for action in ("start", "stop", "restart", "status"):
                    self.assertEqual(sys.service("r443-web", action)[0], init)
                for boot in (False, True):
                    self.assertIn(
                        sys.boot("r443-web", boot)[0], ("rc-update", "systemctl")
                    )
                self.assertIn("nftables", sys.package_commands("ban")[-1])
                self.assertIn("nftables", sys.package_commands("guard")[-1])

    def test_live_listener_protected(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            ip, port = listener.getsockname()
            with self.assertRaises(RuntimeError):
                m.check_port(ip, port)
            with socket.create_connection((ip, port), timeout=2) as conn:
                listener.settimeout(2)
                connection, _ = listener.accept()
                with connection:
                    conn.sendall(b"ok")
                    self.assertEqual(connection.recv(2), b"ok")
        m.check_port(ip, port)

    def test_unknown_environment(self):
        with self.assertRaises(RuntimeError):
            Linux("unknown").validate()
        with self.assertRaises(RuntimeError):
            Linux("unknown").install("tc")

    def test_service_identity(self):
        for distro in ("alpine", "ubuntu", "debian", "rocky"):
            with self.subTest(distro=distro), patch.object(m, "system", Linux(distro)):
                u = m.unit(
                    "r443-xray", "xray", "run -c /opt/reality443/xray.json", "r443x"
                )
                if distro == "alpine":
                    self.assertIn("need r443-web", u)
                    self.assertIn("command_user=", u)
                    self.assertEqual(
                        str(m.system.path("r443-web")), "/etc/init.d/r443-web"
                    )
                else:
                    self.assertIn("Requires=r443-web.service", u)
                    self.assertIn("User=r443x\n", u)
                    self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", u)
                    self.assertNotIn("rc-service", u)
                    self.assertEqual(
                        str(m.system.path("r443-web")),
                        "/etc/systemd/system/r443-web.service",
                    )
                    self.assertIn("ExecStart=/usr/local/bin/r443 tune-boot", TUNE_SERVICE)
                    self.assertIn("/usr/local/bin/r443 firewall-boot", m.system.oneshot("r4-guard"))
                    hop_unit = m.system.oneshot("r4-hy2-hop")
                    self.assertIn("hy2-hop.nft", hop_unit)
                    self.assertIn("r4_hy2_hop", hop_unit)
                    u_no_web = m.unit(
                        "r443-xray",
                        "xray",
                        "run -c /opt/reality443/xray.json",
                        "r443x",
                        need_web=False,
                    )
                    self.assertNotIn("r443-web", u_no_web)
                    self.assertNotIn("Requires=r443-web", TUNE_SERVICE)
                    self.assertNotIn("need r443-web", TUNE_OPENRC)
                    self.assertEqual(
                        m.system.service("demo", "status"),
                        ["systemctl", "is-active", "demo.service"],
                    )

    def test_packaging(self):
        ast.parse((BASE / "r443").read_text(), feature_version=(3, 9))
        for arg in ["-h", "version"]:
            self.assertEqual(
                subprocess.run(
                    [os.sys.executable, "-I", BASE / "r443", arg], capture_output=True
                ).returncode,
                0,
            )
        inst = (BASE / "install.sh").read_text()
        for item in [
            "apt-get",
            "apk add",
            "dnf install",
            "/run/systemd/system",
            "/etc/os-release",
        ]:
            self.assertIn(item, inst)

    def test_ban_prior_state(self):
        for active in (True, False):
            with (
                self.subTest(active=active),
                tempfile.TemporaryDirectory() as tmp,
                contextlib.ExitStack() as stack,
            ):
                d = Path(tmp)
                (d / "ban.json").write_text(
                    m.json.dumps({"running": active, "boot": True})
                )
                stack.enter_context(patch.object(m, "guard", d))
                stack.enter_context(patch.object(m, "jail", d / "jail"))
                sub = stack.enter_context(patch.object(m, "sub"))
                rc = stack.enter_context(patch.object(m, "rc", return_value=0))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                m.unprotect()
                if active:
                    sub.assert_called_once_with(["fail2ban-client", "reload"])
                else:
                    sub.assert_not_called()
                    rc.assert_called_with("fail2ban", "stop")


class WebTests(unittest.TestCase):
    def setUp(self):
        clean = contextlib.ExitStack()
        self.addCleanup(clean.close)
        self.d = Path(clean.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: clean.enter_context(patch.object(*a, **kw))
        self.mock(m, "root", self.d)
        self.mock(m, "front_active", return_value=False)
        self.mock(m, "verify_feed")
        (self.d / "domain").write_text("site.example.org\n")
        (self.d / "caddy.json").write_text("{}")
        self.web = self.d / "www"
        self.web.mkdir()
        self.home = self.web / "index.html"
        self.home.write_text("original")
        self.subs = self.d / "subscriptions"
        self.subs.mkdir()
        self.feed = self.subs / ("sub-" + "a" * 64)
        self.feed.write_bytes(b"private")
        self.stdout = clean.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_query(self):
        m.main(["webroot"])
        self.assertEqual(self.stdout.getvalue(), str(self.web) + "\n")
        m.main(["web"])
        output = self.stdout.getvalue()
        self.assertIn("https://site.example.org/", output)
        self.assertIn(str(self.home), output)
        self.assertNotIn(self.feed.name, output)
        self.assertNotIn("private", output)

    def test_import_rollback(self):
        new = self.d / "custom.html"
        new.write_text("<h1>custom</h1>")
        self.mock(m, "choose", return_value="1")
        self.mock(m, "ask", side_effect=[str(new), str(new)])
        self.mock(m, "page", side_effect=[RuntimeError("test"), None])
        with self.assertRaises(RuntimeError):
            m.site_menu()
        self.assertEqual(self.home.read_text(), "original")
        m.site_menu()
        self.assertEqual(self.home.read_text(), new.read_text())
        self.assertEqual(self.home.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.feed.read_bytes(), b"private")

    def test_web_isolation(self):
        self.assertEqual(m.feed(self.d), self.feed)
        (self.web / "sub-sample").write_text("public")
        self.assertEqual(m.feed(self.d), self.feed)
        self.assertEqual(m.feed_dir(self.d), self.subs)

    def test_restore(self):
        self.mock(m, "choose", return_value="2")
        self.mock(m, "page")
        m.site_menu()
        self.assertEqual(self.home.read_bytes(), m.site_documents("site.example.org")["index.html"])
        self.assertTrue((self.web / "field/images/tetons.webp").is_file())
