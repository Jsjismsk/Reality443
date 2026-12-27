import contextlib
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from src import manager as m


class Ports(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock(m, "root", self.root)
        self.mock(m, "language", "en")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m.socket, "socket", side_effect=AssertionError("Unexpected socket"))
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected command"))
        self.mock(m, "check_port")

    def test_kernel_reservations_and_ephemeral_preference(self):
        settings = ["2053,20000-20100,30001", "32768\t60999"]
        with patch.object(Path, "read_text", side_effect=settings):
            policy = m._kernel_port_ranges()
        self.assertEqual(
            policy, ([(2053, 2053), (20000, 20100), (30001, 30001)], [(32768, 60999)])
        )
        self.mock(m, "_kernel_port_ranges", return_value=policy)
        self.mock(m, "_udp_listeners", return_value={20101, 20500})
        self.mock(m.secrets, "randbelow", return_value=0)
        self.assertEqual(m.random_high_port(exclude_ports={20101}), 20102)
        self.assertEqual(m.pick_https_port({443}), 2083)
        self.assertEqual(
            m.random_hop_range(exclude_ranges=[(20102, 20301)]), "20501-20700"
        )
        m.secrets.randbelow.side_effect = lambda n: n - 1
        self.assertEqual(m.random_high_port(), 32767)
        self.assertEqual(m.random_hop_range(), "32568-32767")

    def test_tight_port_pool_uses_remaining_gap(self):
        self.mock(m, "_kernel_port_ranges", return_value=([(20000, 59799)], [(1024, 65535)]))
        self.mock(m, "_udp_listeners", return_value=set())
        self.assertEqual(m.random_hop_range(), "59800-59999")
        with self.assertRaises(RuntimeError):
            m.random_hop_range(exclude_ports={59800})
        self.assertEqual(m.random_high_port(exclude_ranges=[(59800, 59998)]), 59999)
        with self.assertRaises(RuntimeError):
            m.random_high_port(exclude_ranges=[(59800, 59999)])

    def test_reality_requires_both_public_and_loopback_ports(self):
        self.mock(m, "_kernel_port_ranges", return_value=([], []))
        self.assertEqual(m._recommended_port("x25519", []), 443)
        m.check_port.assert_called_with("127.0.0.1", 8443)
        m.check_port.side_effect = [RuntimeError("busy"), RuntimeError("busy"), None]
        self.assertEqual(m._recommended_port("x25519", []), 2083)
        m.check_port.side_effect = None
        self.assertEqual(m._recommended_port("x25519", [dict(type="ss", port=8443)]), 2053)
        self.assertEqual(m._recommended_port("xhttp", [dict(type="ss", port=18445)]), 2053)
        m.check_port.reset_mock()
        m.available("x25519", 2053)
        self.assertEqual(m.check_port.call_args_list, [call("::", p) for p in (80, 443, 2053)])

    def test_replacing_reality_can_reuse_own_backend(self):
        self.mock(m, "web_enabled", return_value=True)
        self.mock(m, "clients", return_value=[dict(type="vless", port=443, tls=True)])
        m.check_port.side_effect = RuntimeError("busy")
        self.assertEqual(m._recommended_port("mlkem", []), 443)

    def test_manual_ports_and_reserved_internal_range(self):
        for mode in ("x25519", "xhttp-x25519", "xhttp", "hy2"):
            for port in (0, 8443, 18443, 18499, 65536):
                with self.subTest(mode=mode, port=port), self.assertRaises(RuntimeError):
                    m.make_pair("site.example.org", "xray", mode, port=port)
        for raw in ("-1", "1.0", True, "_", "2_003"):
            with self.assertRaises(RuntimeError):
                m.available("socks5", raw, need_web=False)
        m.check_port.assert_not_called()
        m.available("ss2022", 18443, need_web=False)
        self.assertEqual(
            m.check_port.call_args_list,
            [call("::", 18443), call("::", 18443, socket.SOCK_DGRAM)],
        )

    def test_udp_listeners_include_ipv6_but_skip_connected_clients(self):
        with patch.object(
            Path, "read_text",
            side_effect=[
                "header\n0: 00000000:4E20 00000000:0000 07\n1: 00000000:4E21 0100007F:0035 01",
                "header\n0: 00000000000000000000000000000000:4E22 00000000:0000 07",
            ],
        ):
            self.assertEqual(m._udp_listeners(), {20000, 20002})
        self.mock(m, "_udp_listeners", return_value={20002})
        with self.assertRaisesRegex(RuntimeError, "20002"):
            m.available("hy2", 30000, "20000-20002")
        m.available("hy2", 30000, "-")
        with self.assertRaises(RuntimeError):
            m.available("hy2", 30000, "29999-30000")

    def test_hop_bounds_and_fallback_without_proc(self):
        self.mock(m, "_udp_listeners", return_value=None)
        self.assertEqual(m.parse_hop_range("20000-29999"), "20000-29999")
        with self.assertRaises(RuntimeError):
            m.parse_hop_range("20000-30000")
        m._check_hop_free((20000, 20002))
        self.assertEqual(
            m.check_port.call_args_list,
            [call("::", port, socket.SOCK_DGRAM) for port in range(20000, 20003)],
        )

    def test_wizard_rejects_existing_udp_conflicts(self):
        self.mock(m, "_recommended_port", return_value=35000)
        self.mock(m, "random_hop_range", return_value="42000-42199")
        existing = [dict(type="hysteria2", port=22222, ports="40000-40199")]
        for mode, inputs in (
            ("ss2022", ["40199"]),
            ("hy2", ["22222"]),
            ("hy2", ["", "39999-40000"]),
            ("hy2", ["", "22221-22222"]),
        ):
            with patch.object(m, "ask", side_effect=inputs), self.assertRaises(RuntimeError):
                m.protocol_options(mode, existing)

    def test_ss_suggestion_skips_hy2_hopping_range_and_listener(self):
        self.mock(m, "_kernel_port_ranges", return_value=([], []))
        self.mock(m.secrets, "randbelow", return_value=0)
        existing = [dict(type="hysteria2", port=20200, ports="20000-20199")]
        self.assertEqual(m._recommended_port("ss2022", existing), 20201)
        self.assertEqual(m._recommended_port("enc", existing), 20000)

    def test_no_automatic_range_still_allows_a_manual_port(self):
        self.mock(m, "_kernel_port_ranges", return_value=([(20000, 59999)], []))
        self.mock(m, "_udp_listeners", return_value=set())
        self.mock(m, "warn")
        self.mock(m, "ask", side_effect=["15000", "", "", "", ""])
        self.assertEqual(m.protocol_options("hy2"), {"port": 15000, "hop_range": ""})
        self.assertEqual(m.warn.call_count, 2)

    def test_reject_ipv6_source_when_listening_on_ipv4(self):
        m.bind_address.return_value = "0.0.0.0"
        self.mock(m, "_recommended_port", return_value=35000)
        self.mock(m, "warn")
        self.mock(m, "ask", side_effect=["", "2001:db8::/64"])
        with self.assertRaisesRegex(RuntimeError, "IPv6"):
            m.protocol_options("socks5")

    def test_nat_redirect_does_not_take_over_forwarded_traffic(self):
        hy2 = dict(type="hysteria2", port=30000, ports="40000-40199")
        self.assertIn("fib daddr type local", m.hy2_hop_ruleset([hy2]))
        for other in (
            dict(type="ss", port=40199),
            dict(type="hysteria2", port=30001, ports="39999-40000"),
        ):
            with self.assertRaises(RuntimeError):
                m.hy2_hop_ruleset([hy2, other])
        rules = m.ruleset({22}, [hy2])
        self.assertIn("udp dport { 30000 } accept", rules)
        self.assertNotIn("40000", rules)

    def test_no_unrestricted_rule_can_bypass_a_source_filter(self):
        socks = {"type": "socks5", "port": 2222, "r4-source": "2001:db8::/64"}
        with self.assertRaises(RuntimeError):
            m.ruleset({2222}, [socks])

    def test_nft_runtime_failure_restores_boot_policy(self):
        path = self.root / "input.nft"
        for old in (None, b"previous\n"):
            if old:
                path.write_bytes(old)
            with patch.object(m, "sub", side_effect=["", RuntimeError("failed")]) as sub:
                with self.assertRaisesRegex(RuntimeError, "failed"):
                    m.nft_apply("next\n", path)
                self.assertEqual(sub.call_args_list, [
                    call(["nft", "-c", "-f", "-"], b"next\n"),
                    call(["nft", "-f", "-"], b"next\n"),
                ])
            self.assertEqual(path.read_bytes() if path.exists() else None, old)

    def mock_hopping(self):
        unit = self.root / "r4-hy2-hop"
        self.mock(m.system, "path", return_value=unit)
        self.mock(m.system, "exists", return_value=False)
        self.mock(m.system, "enabled", return_value=False)
        self.mock(m.system, "reload")
        self.mock(m, "node_ready", return_value=True)
        self.mock(m, "front_active", return_value=False)
        self.mock(m, "_udp_listeners", return_value=set())
        self.mock(m.shutil, "which", return_value="/usr/sbin/nft")
        client = dict(type="hysteria2", port=30000, ports="40000-40199")
        self.mock(m, "clients", return_value=[client])
        return unit

    def test_hopping_rejects_unowned_service_and_table(self):
        unit = self.mock_hopping()
        self.mock(m, "nft_apply")
        self.mock(m, "sub", return_value="table inet r4_hy2_hop\n")
        unit.write_text("# other user: r4_hy2_hop")
        with self.assertRaises(RuntimeError):
            m.sync_hy2_hop()
        m.clear_hy2_hop()
        self.assertTrue(unit.is_file())
        m.sub.assert_not_called()
        unit.unlink()
        with self.assertRaises(RuntimeError):
            m.sync_hy2_hop()
        m.nft_apply.assert_not_called()
        self.assertFalse(unit.exists())

    def test_hopping_failure_removes_new_boot_service(self):
        unit = self.mock_hopping()
        self.mock(m, "sub", return_value="")
        m.system.enabled.side_effect = [False, False, True]
        self.mock(m, "nft_apply", side_effect=RuntimeError("failed"))
        with self.assertRaisesRegex(RuntimeError, "failed"):
            m.sync_hy2_hop()
        self.assertFalse(unit.exists())
        self.assertEqual(m.system.reload.call_count, 2)
        m.sub.assert_has_calls([
            call(m.system.boot("r4-hy2-hop", True)),
            call(m.system.boot("r4-hy2-hop", False)),
        ])


if __name__ == "__main__":
    unittest.main()
