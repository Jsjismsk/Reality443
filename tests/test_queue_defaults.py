"""Protect administrator-owned queue settings and startup ordering."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.linux import Linux
from src.tune_policy import CA, CT, IP, MAX_CT, QDISC
from src.tune_probe import LinuxProbe, queue_layout
from src.tune_sources import TuneSources


def pfifo():
    return {
        "kind": "pfifo_fast",
        "handle": "0:",
        "root": True,
        "refcnt": 2,
        "options": {
            "bands": 3,
            "priomap": [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
            "multiqueue": False,
        },
    }


class ImplicitQueue(unittest.TestCase):
    def test_standard_pfifo_and_compact_response(self):
        for r in (pfifo(), dict(root=True, kind="pfifo_fast", handle="0:")):
            self.assertTrue(queue_layout([r])["simple"])
        for kind in ("fq", "fq_codel"):
            info = queue_layout([dict(root=True, kind=kind, handle="0:")])
            self.assertEqual(info["root"], kind)
            self.assertTrue(info["simple"])

    def test_explicit_handle_is_never_adopted(self):
        for handle in ("abc:", "8000:", "100:", "", None):
            self.assertFalse(queue_layout([dict(pfifo(), handle=handle)])["simple"])

    def test_custom_options_and_offload(self):
        for k, v in (("bands", 4), ("priomap", [1] * 16), ("extra", "option")):
            q = pfifo()
            q["options"][k] = v
            self.assertFalse(queue_layout([q])["simple"])
        self.assertFalse(queue_layout([dict(pfifo(), offloaded=True)])["simple"])

    def test_classful_or_foreign_tree_is_unchanged(self):
        for label in ("cake", "netem", "hfsc", "htb", "tbf", "mqprio", "noqueue"):
            self.assertFalse(queue_layout([dict(root=True, kind=label, handle="0:")])["simple"])
        self.assertFalse(queue_layout([pfifo(), dict(kind="fq", parent=":7")])["simple"])


class StartupOrder(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = {
            CA: "cubic",
            QDISC: "pfifo_fast",
            CT + "buckets": "8192",
            MAX_CT: "8192",
            IP + "tcp_rmem": "4096 131072 6291456",
        }

    def place(self, name, content):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return p

    def scan(self, distro="debian"):
        return TuneSources(LinuxProbe(Linux(distro), self.root)).scan(self.live, [], {})

    def test_shadowed_basenames_and_global_order(self):
        self.place("usr/lib/sysctl.d/50-common.conf", f"{CA}=vendor")
        self.place("run/sysctl.d/50-common.conf", f"{CA}=runtime")
        self.place("etc/sysctl.d/50-common.conf", f"{CA}=reno")
        self.place("etc/sysctl.d/80-alg.conf", "-net/ipv4/tcp_congestion_control = bbr # manual")
        self.place("usr/lib/sysctl.d/90-alg.conf", f"{CA}=cubic")
        values = self.scan()[0][CA]
        self.assertEqual([v["value"] for v in values["definitions"]], ["reno", "bbr", "cubic"])
        self.assertTrue(values["conflict"])

    def test_debian_legacy_unlinked_and_linked_sysctl_conf(self):
        conf = self.place("etc/sysctl.conf", f"{MAX_CT} = 12345")
        v = self.scan()[0][MAX_CT]
        self.assertTrue(v["conflict"])
        self.assertIsNone(v["value"])
        conf.with_suffix(".d").mkdir()
        (self.root / "etc/sysctl.d/99-sysctl.conf").symlink_to("../sysctl.conf")
        v = self.scan()[0][MAX_CT]
        self.assertEqual(v["value"], "12345")

    def test_alpine_etc_and_run_sequence(self):
        self.place("lib/sysctl.d/30-fq.conf", f"{CA}=bbr")
        self.place("etc/sysctl.d/33-r4.conf", f"{CA}=reno")
        self.place("etc/sysctl.conf", f"{CA}=cubic")
        self.place("run/sysctl.d/00-last.conf", f"{CA}=westwood")
        result = self.scan("alpine")[0][CA]
        self.assertEqual(
            [v["value"] for v in result["definitions"]], ["bbr", "reno", "cubic", "westwood"]
        )
        self.assertEqual(result["value"], "westwood")
        self.assertTrue(result["conflict"])

    def test_module_inventory_cannot_trigger_modprobe(self):
        self.place("etc/modules-load.d/50-manual.conf", "tcp_bbr\nsch_fq\nnf_conntrack\nveth\n")
        modules = self.scan()[1]
        self.assertEqual([m["name"] for m in modules], ["tcp_bbr", "sch_fq", "nf_conntrack"])

    def test_boot_script_not_executed_and_not_exported(self):
        self.place("etc/rc.local", "sysctl -w " + CA + "=westwood\nsensitive content\n")
        result = self.scan()[0][CA]
        self.assertTrue(result["conflict"])
        self.assertEqual(result["source"], "/etc/rc.local")
        self.assertNotIn("sensitive", str(result))

    def test_custom_queue_service_blocks_controller_changes(self):
        self.place(
            "etc/systemd/system/manual.service",
            "ExecStart=/usr/sbin/tc qdisc replace dev ens5 root cake",
        )
        result = self.scan()[0]
        self.assertTrue(result[QDISC]["conflict"])
        self.assertTrue(result[CA]["conflict"])

    def test_glob_and_explicit_assignments(self):
        self.place("etc/sysctl.d/70-example.conf", "net.ipv4.tcp_* = 7\n" + CA + " = cubic\n")
        r = self.scan()[0]
        self.assertTrue(r[CA]["conflict"])
        self.assertEqual(r[CA]["value"], "cubic")

    def test_unknown_live_settings(self):
        self.live[CA] = "westwood"
        self.live[QDISC] = "cake"
        self.live[MAX_CT] = "11111"
        r = self.scan()[0]
        self.assertTrue(all(r[k]["nonstandard"] for k in (CA, QDISC, MAX_CT)))
        self.assertEqual(r[IP + "tcp_rmem"]["source"], "kernel-compatible")
