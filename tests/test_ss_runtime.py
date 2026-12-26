"""No real service, external address or credential is used by these tests."""

import base64
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from src import ss_runtime as rt


KEY = base64.b64encode(bytes(range(16))).decode()
METHOD = "2022-blake3-aes-128-gcm"


def model():
    endpoints = [
        {"tag": f"node-{n}", "protocol": "shadowsocks", "listen": "::", "port": 22000 + n,
         "settings": {"method": METHOD, "password": KEY, "network": "tcp,udp"}}
        for n in range(2)
    ]
    endpoints.append({"tag": "other", "protocol": "vless", "port": 443})
    exits = [
        {"tag": f"exit-{n}", "protocol": "shadowsocks",
         "settings": {"address": "example.org", "port": 32000,
                      "method": METHOD, "password": KEY}}
        for n in (1, 2)
    ]
    return {
        "inbounds": endpoints,
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, *exits],
        "routing": {"rules": [
            {"inboundTag": ["node-1"], "outboundTag": "exit-1"},
            {"inboundTag": ["other"], "outboundTag": "exit-2"},
        ]},
    }


class Runtime(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.d = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.mock(rt, "ROOT", self.d)
        self.mock(rt, "bridge", side_effect=[
            (30000 + n, f"user-{n}", f"password-{n}") for n in range(30)
        ])
        self.mock(rt.os, "umask")
        self.mock(rt.subprocess, "run", side_effect=AssertionError("Unexpected program"))
        self.popen = self.mock(rt.subprocess, "Popen", side_effect=AssertionError("Unexpected program"))

    def test_independent_authenticated_listeners_keep_routes(self):
        original = model()
        xray, listeners, exits = rt.compile_config(original)
        self.assertEqual(model(), original)
        self.assertEqual([s["mode"] for s in listeners], ["tcp_and_udp", "tcp_only"])
        self.assertEqual([s["server_port"] for s in listeners], [22000, 22001])
        self.assertEqual(len(exits), 1)
        self.assertEqual(len({l["outbound_proxy"] for l in listeners}), 2)
        for ib, ss in zip(xray["inbounds"], listeners):
            target = urlsplit(ss["outbound_proxy"])
            self.assertEqual((target.scheme, target.hostname), ("socks5", rt.LOCAL))
            self.assertEqual((ib["protocol"], ib["listen"], ib["port"]),
                             ("socks", rt.LOCAL, target.port))
            self.assertEqual(ib["settings"]["auth"], "password")
            self.assertEqual(ib["settings"]["accounts"],
                             [{"user": target.username, "pass": target.password}])
            self.assertEqual(ss["password"], KEY)
            self.assertEqual(ss["method"], METHOD)
        self.assertNotIn(KEY, json.dumps(xray))
        self.assertEqual(xray["inbounds"][2], original["inbounds"][2])
        self.assertEqual(xray["routing"]["rules"][1:], original["routing"]["rules"])
        deny = xray["routing"]["rules"][0]
        self.assertEqual(deny["port"], "25")
        self.assertEqual(deny["inboundTag"], ["node-0", "node-1"])
        self.assertIn({"tag": deny["outboundTag"], "protocol": "blackhole"}, xray["outbounds"])
        self.assertEqual(xray["outbounds"][1]["settings"], xray["outbounds"][2]["settings"])
        for cidr in ("127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7"):
            self.assertIn(cidr, rt.ACL)

    def test_distinct_credentials_require_distinct_local_bridges(self):
        for method in ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"):
            cfg = model()
            cfg["outbounds"][2]["settings"].update(method=method, password="示例+@?%:/#")
            xray, _, exits = rt.compile_config(cfg)
            self.assertEqual(len(exits), 2)
            self.assertIn(("example.org", 32000, method, "示例+@?%:/#"), exits)
            self.assertNotEqual(xray["outbounds"][1]["settings"]["port"],
                                xray["outbounds"][2]["settings"]["port"])
            self.assertEqual(xray["outbounds"][2]["tag"], "exit-2")

    def test_bad_credentials_rejected(self):
        for method, password in ((METHOD, "bad"), ("none", KEY), ("bogus", KEY)):
            cfg = model()
            cfg["outbounds"][1]["settings"].update(method=method, password=password)
            with self.assertRaises(ValueError):
                rt.compile_config(cfg)

    def test_non_shadowsocks_unmodified(self):
        cfg = {"inbounds": [{"protocol": "vless", "port": 443}],
               "outbounds": [{"protocol": "freedom"}]}
        self.assertEqual(rt.compile_config(cfg), (cfg, [], {}))
        rt.bridge.assert_not_called()

    def test_check_accepts_staged_file_and_uses_only_xray(self):
        path = self.d / "staged" / "xray.json"
        path.parent.mkdir()
        path.write_text(json.dumps(model()))
        rt.subprocess.run.side_effect = None
        rt.subprocess.run.return_value = Mock(returncode=0)
        self.mock(rt.os, "geteuid", return_value=0)
        self.assertEqual(rt.main(["--check", str(path)]), 0)
        command = rt.subprocess.run.call_args
        self.assertEqual(command.args[0][0], self.d / "xray")
        self.assertIn("stdin:", command.args[0])
        self.assertIn("-test", command.args[0])
        self.assertNotIn(KEY, str(command.args[0]))
        self.assertNotIn(KEY.encode(), command.kwargs["input"])
        self.popen.assert_not_called()
        self.assertRaises(RuntimeError, rt.main, [])

    def test_anonymous_config_fd(self):
        with rt.private_files(self.d) as (put, fds):
            path = Path(put({"password": KEY}))
            self.assertEqual(json.loads(path.read_text()), {"password": KEY})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            if rt.sys.platform.startswith("linux") and Path("/proc/self/fd").is_dir():
                self.assertEqual(list(self.d.iterdir()), [])
                self.assertTrue(fds)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def fake_service(self):
        self.handlers = {}
        self.mock(rt.signal, "signal", side_effect=self.handlers.__setitem__)
        self.mock(rt, "parent_guard", return_value=None)
        self.children, self.paths = {}, []

        def start(args, **kwargs):
            exe = args[0].name
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertNotIn(KEY, repr(args))
            self.assertNotIn("password-", repr(args))
            if exe != "xray":
                self.assertEqual(kwargs["env"], {})
                path = Path(args[-1])
                self.paths.append(path)
                blob = json.loads(path.read_text())
                if exe == "sslocal":
                    proxy = blob["locals"][0]
                    self.assertEqual(proxy["local_address"], rt.LOCAL)
                    self.assertEqual(blob["mode"], "tcp_and_udp")
                    auth = json.loads(Path(proxy["socks5_auth_config_path"]).read_text())
                    self.assertEqual(auth["password"]["users"][0]["user_name"], "user-0")
                else:
                    self.assertEqual(Path(blob["acl"]).read_text(), rt.ACL)
            else:
                self.assertNotIn(KEY.encode(), kwargs["stdin"].read())
            proc = Mock()
            proc.poll.return_value = None
            self.children[exe] = proc
            return proc

        self.popen.side_effect = start
        self.mock(rt.time, "sleep")

    def test_clean_signal_shutdown(self):
        self.fake_service()
        rt.time.sleep.side_effect = lambda _: self.handlers[signal.SIGTERM](signal.SIGTERM, None)
        self.assertEqual(rt.serve(*rt.compile_config(model())), 0)
        self.assertEqual(set(self.children), {"xray", "sslocal", "ssserver"})
        for proc in self.children.values():
            proc.terminate.assert_called_once_with()
            proc.wait.assert_called_once()
        self.assertFalse(any(p.exists() for p in self.paths))

    def test_any_child_failure_reaps_others(self):
        self.fake_service()

        def crash(_):
            self.children["ssserver"].poll.return_value = 0
            self.children["sslocal"].wait.side_effect = [subprocess.TimeoutExpired("sslocal", 3), 0]

        rt.time.sleep.side_effect = crash
        with contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(rt.serve(*rt.compile_config(model())), 1)
        self.assertNotIn(KEY, out.getvalue())
        self.assertIn("ssserver", out.getvalue())
        self.children["xray"].terminate.assert_called_once()
        self.children["sslocal"].kill.assert_called_once()
        for proc in self.children.values():
            proc.wait.assert_called()

    def test_failed_launch_reaps_previously_started_cores(self):
        self.fake_service()
        real_start = self.popen.side_effect

        def start(args, **kwargs):
            if args[0].name == "ssserver":
                raise FileNotFoundError
            return real_start(args, **kwargs)

        self.popen.side_effect = start
        with self.assertRaises(FileNotFoundError):
            rt.serve(*rt.compile_config(model()))
        self.assertEqual(set(self.children), {"xray", "sslocal"})
        for proc in self.children.values():
            proc.terminate.assert_called_once()
            proc.wait.assert_called_once()
        self.assertFalse(any(p.exists() for p in self.paths))
