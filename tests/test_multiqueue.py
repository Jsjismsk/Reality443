"""Active queue shape, route fanout and dual-stack policy are observation only."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.network import tune_args
from src.tune_policy import CA, IP, QDISC, TuningPolicy
from src.tune_probe import LinuxProbe, queue_layout, selected_routes
from src.tune_store import tune_clean


def tree(children=("fq", "fq"), handle="0:"):
    return [dict(kind="mq", handle=handle, root=True, drops=9)] + [
        dict(kind=kind, parent=f":{i:x}", handle="0:", drops=i) for i, kind in enumerate(children, 1)
    ]


class QueueInventory(unittest.TestCase):
    def test_already_using_fq_under_mq(self):
        info = queue_layout(tree(), 2)
        self.assertEqual((info["root"], info["leaves"], info["handle"]), ("mq", {"fq": 2}, "0:"))
        self.assertFalse(info["simple"])
        self.assertTrue(info["complete"])
        self.assertEqual(info["drops"], 9)
        self.assertEqual(info["leaf_drops"], [1, 2])

    def test_mq_hierarchy_is_never_replaced(self):
        for kinds in (("fq", "cake"), ("fq_codel", "fq_codel"), ("pfifo_fast",) * 3, ("hfsc", "tbf")):
            root = queue_layout(tree(kinds), len(kinds))
            self.assertFalse(root["simple"])
            self.assertEqual(sum(root["leaves"].values()), len(kinds))

    def test_hexadecimal_minors(self):
        root = queue_layout(tree(("fq",) * 18), 18)
        self.assertEqual(root["leaves"], {"fq": 18})
        self.assertTrue(root["complete"])

    def test_explicit_mq_handle_or_mismatch_not_treated_as_simple(self):
        for rows, channels in ((tree(handle="abc1:"), 2), (tree(), 4), (tree(()), 1)):
            self.assertFalse(queue_layout(rows, channels)["simple"])
        self.assertFalse(queue_layout(tree(), 1)["complete"])

    def test_duplicate_leaves(self):
        rows = tree()
        rows[2]["parent"] = ":1"
        self.assertFalse(queue_layout(rows, 2)["complete"])

    def test_egress_separate_from_clsact(self):
        rows = tree() + [dict(kind="clsact", handle="ffff:")]
        self.assertEqual(queue_layout(rows, 2)["leaves"], {"fq": 2})
        self.assertFalse(queue_layout(rows, 2)["simple"])

    def test_no_queue_is_fabricated_for_malformed_tc(self):
        for rows in (None, "", [], [{}], [1], tree() + tree(), [dict(root=True, kind="")]):
            self.assertIsNone(queue_layout(rows)["root"])
            self.assertFalse(queue_layout(rows)["simple"])


class RouteDiscovery(unittest.TestCase):
    def test_different_route_metrics(self):
        rows = [dict(dst="default", dev=d, metric=m) for d, m in (("a", 9), ("b", 8), ("z", 4))]
        rows[-1]["flags"] = ["linkdown"]
        self.assertEqual([r[2] for r in selected_routes(rows)], ["b"])

    def test_equal_cost_and_policy_tables_retained(self):
        routes = [dict(dst="default", dev=d) for d in ("a", "b")]
        routes.append(dict(dst="default", table=100, dev="tun4", metric=1000))
        self.assertEqual({route[2] for route in selected_routes(routes)}, {"a", "b", "tun4"})

    def test_multipath_with_no_live_default(self):
        rows = [dict(dst="default", nexthops=[dict(dev="a"), dict(dev="b", flags=["dead"])])]
        self.assertEqual(selected_routes(rows), [("main", 0, "a", "", "")])
        self.assertEqual(selected_routes([dict(dst="::/0", type="blackhole", dev="nope")]), [])

    def test_only_actual_ip_route_and_tc_reads(self):
        p = LinuxProbe(SimpleNamespace())
        commands = []

        def fake(*args, **kwargs):
            commands.append(args)
            if "rule" in args:
                return [{"src": "all", "table": "main"}]
            if "route" in args:
                return (
                    [{"dst": "default", "dev": "enp3s0", "gateway": "192.0.2.1"}] if "-4" in args else []
                )
            if "link" in args:
                return [dict(ifname="enp3s0", mtu=1480)]
            if "qdisc" in args:
                return tree()
            return []

        with (
            patch.object(p, "query", side_effect=fake),
            patch.object(p, "command", return_value=None),
            patch.dict("os.environ", {}, clear=True),
        ):
            net = p.network()
        self.assertNotIn("192.0.2.1", str(net))
        self.assertFalse(net["simple"])
        self.assertEqual(net["interfaces"]["enp3s0"]["mtu"], 1480)
        for args in commands:
            self.assertFalse(set(args) & {"add", "set", "replace", "del", "change", "modprobe"})

    def test_ssh_route_change_fails_health_check(self):
        p = LinuxProbe(SimpleNamespace())
        p._routes = "original"
        p._health = p.signature([])
        with (
            patch.object(p, "network", side_effect=lambda: setattr(p, "_routes", "changed")),
            patch.object(p, "listeners", return_value=[]),
        ):
            self.assertFalse(p.healthy(None))


class AlgorithmSelection(unittest.TestCase):
    def rows(self, **updates):
        net = dict(simple=True, root="pfifo_fast", special=False, fq_ready=True)
        net.update(updates)
        facts = dict(
            values={
                CA: "cubic",
                QDISC: "pfifo_fast",
                IP + "tcp_available_congestion_control": "reno cubic bbr",
            },
            sources={},
            network=net,
            sockets=dict(flows=0),
            memory=dict(effective=1 << 30, available=1 << 29),
            services=[dict(name="xray", verified=True, listeners=1, tcp=True, udp=False)],
            window=dict(delta={}),
            tracking=dict(),
        )
        return facts

    def decision(self, f, *args):
        p = TuningPolicy(f, tune_args(args), tune_clean())
        p.algorithms()
        return p.rows

    def test_only_default_after_support_check(self):
        f = self.rows()
        rows = self.decision(f)
        self.assertEqual((rows[CA]["target"], rows[QDISC]["target"]), ("bbr", "fq"))
        f["values"][IP + "tcp_available_congestion_control"] = "reno cubic"
        rows = self.decision(f)
        self.assertEqual((rows[CA]["target"], rows[QDISC]["target"]), ("cubic", "pfifo_fast"))

    def test_protect_fq_codel_cake_and_managed_tc(self):
        for label in ("cake", "fq_codel", "mq", "noqueue", "htb"):
            f = self.rows(simple=False, root=label)
            f["values"][QDISC] = label
            rows = self.decision(f)
            self.assertEqual(rows[CA]["target"], "cubic")
            self.assertEqual(rows[QDISC]["target"], label)

    def test_no_registered_fq(self):
        rows = self.decision(self.rows(fq_ready=False))
        self.assertEqual(rows[QDISC]["target"], "pfifo_fast")
        self.assertEqual(rows[CA]["target"], "bbr")

    def test_algorithm_opt_out_also_keeps_default_scheduler(self):
        rows = self.decision(self.rows(), "--exclude", CA)
        self.assertEqual(rows[CA]["action"], "SKIP")
        self.assertEqual(rows[QDISC]["target"], "pfifo_fast")

    def test_no_touch_when_policy_nat_or_tun(self):
        rows = self.decision(self.rows(special=True))
        self.assertEqual(rows[CA]["action"], "SKIP")
        self.assertEqual(rows[QDISC]["action"], "SKIP")
