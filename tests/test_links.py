"""Έλεγχοι σύνδεσης σε κόμβο και καρτέλας router με συνθετικά δεδομένα, χωρίς δίκτυο ή παράθυρα."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netcheck import details, logic  # noqa: E402


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.routers = [
            {"key": "main", "name": "Α", "macs": ["02:00:00:00:00:01"]},
            {"key": "side", "name": "Β", "macs": ["02:00:00:00:00:02"]},
        ]
        self.mac = "02:00:00:00:00:10"

    def test_explicit_parent_wins_over_stronger_signal(self):
        item = {"mac": self.mac, "via": self.routers[1]["macs"][0], "band": "5G"}
        radios = {"main": {self.mac: 112}, "side": {self.mac: 42}}
        logic.assign_link(item, self.routers, radios, reported=True)
        self.assertEqual((item["via_key"], item["via_name"], item["signal"]), ("side", "Β", 42))

    def test_never_use_another_nodes_signal(self):
        item = {"mac": self.mac, "via": self.routers[1]["macs"][0]}
        logic.assign_link(item, self.routers, {"main": {self.mac: 90}}, reported=True)
        self.assertEqual(item["via_key"], "side")
        self.assertIsNone(item["signal"])

    def test_plain_arp_does_not_imply_main(self):
        item = {"mac": self.mac}
        logic.assign_link(item, self.routers, {}, reported=False)
        self.assertIsNone(item["via_key"])
        self.assertFalse(item["via_name"])
        self.assertIsNone(item["signal"])

    def test_configured_cable_overrides_router_report(self):
        # Το run.check εφαρμόζει το δηλωμένο καλώδιο πριν από το assign_link.
        item = {"mac": self.mac, "via": self.routers[0]["macs"][0], "band": "καλώδιο"}
        radios = {"main": {self.mac: 98}, "side": {self.mac: 48}}
        logic.assign_link(item, self.routers, radios, reported=True, wired_key="side")
        self.assertEqual(item["via_key"], "side")
        self.assertIsNone(item["signal"])

    def test_unknown_parent_does_not_imply_main(self):
        item = {"mac": self.mac, "via": "02:00:00:00:00:09", "band": "5G"}
        logic.assign_link(item, self.routers, {}, reported=True)
        self.assertIsNone(item["via_key"])

    def test_single_wifi_match_without_parent(self):
        item = {"mac": self.mac, "via": None, "band": "2.4G"}
        logic.assign_link(item, self.routers, {"main": {}, "side": {self.mac: 67}}, reported=True)
        self.assertEqual((item["via_key"], item["signal"]), ("side", 67))

    def test_unresolved_multiple_radios(self):
        item = {"mac": self.mac, "via": None, "band": "2.4G"}
        logic.assign_link(item, self.routers, {"main": {self.mac: 81}, "side": {self.mac: 65}}, reported=True)
        self.assertIsNone(item["via_key"])
        self.assertIsNone(item["signal"])

    def test_failed_siblings_are_independent(self):
        nodes = [
            {"key": "main", "name": "Α", "state": logic.OK},
            {"key": "left", "name": "Β", "parent": "main", "state": logic.BAD},
            {"key": "right", "name": "Γ", "parent": "main", "state": logic.BAD},
            {"key": "leaf", "name": "Δ", "parent": "left", "state": logic.BAD},
        ]
        result = logic.chain(nodes)
        self.assertEqual([n["state"] for n in result], [logic.OK, logic.BAD, logic.BAD, logic.GREY])
        self.assertIn("Β", result[-1]["text"])

    def test_graph_parent_requires_direct_known_link(self):
        routers = [{"key": k, "ip": k} for k in ("a", "b", "c", "d")]
        graph = {"ip": "a", "leafs": [{"ip": "b", "leafs": [{"ip": "c"}]},
                                      {"ip": "other", "leafs": [{"ip": "d"}]}]}
        self.assertEqual(logic.mesh_parents({"graph": graph}, routers), {"b": "a", "c": "b"})
        self.assertEqual(logic.mesh_parents(None, routers), {})


class NodeDetailsTests(unittest.TestCase):
    def test_clients_weak_first_without_routers_or_other_nodes(self):
        devices = {
            "known": [{"name": "A", "via_key": "side", "signal": 90},
                      {"name": "B", "via_key": "side", "is_router": True},
                      {"name": "C", "via_key": "main"},
                      {"name": "D", "via_key": "side", "band": "καλώδιο", "signal": 1}],
            "unknown": [{"name": "E", "via_key": "side", "signal": 48}, {"name": "F"}],
            "private": [{"name": "G", "via_key": "side", "signal": 68}],
        }
        pairs = details._clients(devices, "side")
        self.assertEqual([item["name"] for item, _ in pairs], ["E", "G", "A", "D"])
        self.assertIsNone(pairs[-1][1])

    def test_partial_login_is_separate_from_successful_ping(self):
        node = {"key": "side", "parent": "main", "state": logic.OK, "login": "partial",
                "ping": {"got": 4, "sent": 4, "avg": 6}}
        report = {"nodes": [{"key": "main", "name": "Α"}, node], "router": {"status": "ok"}}
        stats = {"n": 0, "missing": 1, "weak": 0, "bad": 0}
        rows = dict(details._node_rows(node, report, stats))
        self.assertIn("4/4", rows["PING"])
        self.assertIn("Μερική", rows["ΣΤΟΙΧΕΙΑ ROUTER"])
        self.assertIn("Χωρίς μέτρηση", rows["ΣΥΝΔΕΣΗ MESH"])


if __name__ == "__main__":
    unittest.main()
