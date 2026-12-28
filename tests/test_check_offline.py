"""Ολόκληρος έλεγχος με συνθετικές αποκρίσεις και αρχεία σε προσωρινό φάκελο."""
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netcheck import logic, observations, run  # noqa: E402

MAIN, NODE, CLIENT = ("02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03")
MARKER = "synthetic-credential-for-isolation-test"


def ping_result(count, online):
    return {"sent": count, "got": count if online else 0, "avg": 3 if online else None,
            "jitter": 1 if online else None, "loss": 0 if online else 100}


class OfflineCheck(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd())))
        paths = {k: self.root / v.relative_to(run.ROOT) for k, v in vars(run).items()
                 if isinstance(v, Path) and v.is_relative_to(run.ROOT)}
        self.enterContext(patch.multiple(run, **paths))
        self.probes = self.enterContext(patch.object(run, "probes", spec_set=run.probes))
        self.probes.norm_mac.side_effect = logic.norm_mac
        self.probes.ping.side_effect = lambda ip, count=4: ping_result(count, True)
        self.probes.dns.return_value = {"ok": True, "ms": 4}
        self.probes.dns_router.return_value = {"ok": True, "ms": 2}
        self.probes.home_assistant.return_value = {"ok": True, "ms": 3}
        self.probes.pc_link.return_value = {"speed": "1 Gbps"}
        self.probes.sweep.return_value = None
        self.probes.arp_table.return_value = {}
        self.router = self.enterContext(patch.object(run, "Router", autospec=True))
        self.node = self.enterContext(patch.object(run, "read_node", autospec=True))
        self.node.return_value = ("ok", {"status": {"upTime": 864000},
                                          "wcd": {"list": [{"mac": CLIENT, "signal": 51}]}})
        self.leaf = {"ip": "192.0.2.2", "link_type": "wireless", "signal": 2}
        self.raw = {"status": {"upTime": 864000}, "topo": {"graph": {
            "ip": "192.0.2.1", "leafs": [self.leaf]}}, "devices": {"list": [
                {"mac": NODE, "ip": [{"ip": "192.0.2.2"}], "isap": 1},
                {"mac": CLIENT, "ip": [{"ip": "192.0.2.3"}], "parent": NODE, "type": 1}]}}
        self.router.return_value.read_all.return_value = self.raw
        run.save_json(run.CONFIG, {"routers": [
            {"key": "office", "name": "FakeGateway", "ip": "192.0.2.1", "macs": [MAIN]},
            {"key": "node", "name": "FakeNode", "ip": "192.0.2.2", "macs": [NODE], "parent": "office"}],
            "devices": {NODE: "FakeNode", CLIENT: "FakeTablet"}, "home_assistant": "192.0.2.4"})

    def check_sample(self):
        self.steps = Mock()
        report = run.check(MARKER, self.steps)
        self.router.return_value.read_all.assert_called_once_with(MARKER)
        self.node.assert_called_once()
        self.assertEqual(json.loads(run.LAST.read_text(encoding="utf-8"))["verdict"], report["verdict"])
        self.hist, = run.history_tail()
        self.presence, = run.presence_tail()
        self.obs, = observations.tail(run.OBSERVATIONS)
        self.assertEqual(self.hist["internet_state"], report["internet"]["state"])
        self.assertEqual(self.hist["verdict_state"], report["verdict"]["state"])
        self.assertEqual(self.hist["time"], self.obs["time"])
        self.assertEqual(self.obs["time"], self.presence["t"])
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(MARKER.encode(), path.read_bytes())
        raw = run.OBSERVATIONS.read_text(encoding="utf-8")
        for field in ("FakeGateway", "FakeNode", "FakeTablet", "192.0.2.", MAIN, NODE):
            self.assertNotIn(field, raw)
        return report

    def test_mesh_grade1_with_good_ping_stays_ok(self):
        self.leaf["signal"] = 1                                  # βαθμός 1 της Xiaomi, αλλά το ping είναι μια χαρά
        report = self.check_sample()
        node = report["nodes"][1]
        self.assertEqual(node["ping"]["got"], node["ping"]["sent"])
        self.assertEqual(node["sig"]["state"], logic.OK)         # πληροφοριακό, όχι «αδύναμο»
        self.assertEqual(report["verdict"]["state"], logic.OK)   # δεν βάφει πορτοκαλί όλο το ταμπλό
        self.steps.assert_any_call("routers", logic.OK)
        self.assertEqual(self.hist["bad"], [])
        self.assertFalse(self.presence["partial"])
        self.assertEqual(self.obs["devices"], {CLIENT: ["node", 51]})
        self.assertEqual(self.obs["nodes"]["node"][0], logic.OK)

    def test_node_login_error_does_not_mean_offline(self):
        self.node.return_value = ("error", None)
        node = self.check_sample()["nodes"][1]
        self.assertEqual(node["login"], "error")
        self.assertIn(node["state"], (logic.OK, logic.WARN))
        self.assertNotIn("FakeNode", self.hist["bad"])
        self.assertIsNone(self.obs["devices"][CLIENT][1])

    def test_missing_router_list_is_partial(self):
        self.raw.pop("devices")
        self.node.return_value = ("ok", {"status": {"upTime": 864000}})
        report = self.check_sample()
        self.assertEqual(report["devices"]["source"], "pc")
        self.assertTrue(self.presence["partial"])
        self.assertEqual(self.obs["devices"], {})
        self.assertEqual(report["verdict"]["state"], logic.WARN)
        self.steps.assert_any_call("devices", logic.WARN)

    def test_router_dns_down_is_visible(self):
        self.probes.dns_router.return_value = {"ok": False, "ms": None}
        report = self.check_sample()
        self.assertIn("DNS του router", report["verdict"]["text"])
        self.assertEqual(report["verdict"]["state"], logic.BAD)
        self.assertIn("Ίντερνετ", self.hist["bad"])

    def test_missing_mesh_grade_is_grey_not_green(self):
        self.leaf.pop("signal")
        report = self.check_sample()
        self.assertEqual(report["nodes"][1]["sig"]["state"], logic.GREY)
        self.assertNotIn("sig", report["nodes"][0])              # το κύριο δεν έχει «πάνω» κόμβο
        self.assertIn("FakeNode: δουλεύει, αλλά το κύριο router δεν δίνει σήμα mesh", report["verdict"]["sub"])
        self.assertEqual(report["verdict"]["state"], logic.OK)   # ουδέτερο, όχι συναγερμός

    def test_no_topo_at_all_is_not_blamed_on_office(self):
        self.raw.pop("topo")                                     # το κύριο router δεν έστειλε καθόλου χάρτη mesh
        report = self.check_sample()
        self.assertNotIn("sig", report["nodes"][1])
        self.assertNotIn("δεν δίνει σήμα mesh", report["verdict"]["sub"])

    def test_ha_missing_mini_pc_explained(self):
        cfg = run.read_config()
        host = "02:00:00:00:00:09"
        cfg.update(home_assistant_mac="02:00:00:00:00:08", home_assistant_host=host,
                   watch=[{"name": "Mini PC", "mac": host, "ip": "192.0.2.9", "always_on": True, "no_ping": True}])
        run.save_json(run.CONFIG, cfg)
        self.probes.home_assistant.return_value = {"ok": False, "ms": None}
        self.probes.ping.side_effect = lambda ip, count=4: ping_result(count, ip != "192.0.2.4")
        report = self.check_sample()
        self.assertEqual(report["ha"]["state"], logic.BAD)
        self.assertIn("Mini PC δεν φαίνεται", report["ha"]["text"])
        self.assertIn("Mini PC", self.hist["bad"])

    def test_ha_unset_is_grey(self):
        cfg = run.read_config()
        cfg.pop("home_assistant")
        run.save_json(run.CONFIG, cfg)
        report = self.check_sample()
        self.assertEqual(report["ha"]["state"], logic.GREY)
        self.probes.home_assistant.assert_not_called()

    def test_node_without_topo_by_config(self):
        cfg = run.read_config()
        cfg["routers"][1]["mesh_signal"] = False
        run.save_json(run.CONFIG, cfg)
        self.leaf.pop("signal")
        report = self.check_sample()
        self.assertNotIn("sig", report["nodes"][1])
        self.assertEqual(report["verdict"]["text"], "Όλα καλά στο σπίτι")

    def test_reboot_stays_visible_without_alarm(self):
        self.node.return_value = ("ok", {"status": {"upTime": 5 * 3600}})
        report = self.check_sample()
        self.assertEqual(report["nodes"][1]["state"], logic.OK)
        self.assertIn("5 ώρες", report["nodes"][1]["text"])
        self.assertIn("5 ώρες", report["verdict"]["sub"])

    def test_recent_reboot_is_orange(self):
        self.node.return_value = ("ok", {"status": {"upTime": 900}})
        report = self.check_sample()
        self.assertEqual(report["nodes"][1]["state"], logic.WARN)
        self.assertIn("15 λεπτά", report["verdict"]["sub"])

    def test_one_lost_ping_is_rechecked(self):
        lost = {"sent": 4, "got": 3, "avg": 3, "jitter": 1, "loss": 25}
        self.probes.ping.side_effect = lambda ip, count=4: lost if count == 4 else ping_result(count, True)
        self.assertEqual(self.check_sample()["nodes"][1]["state"], logic.OK)

    def test_gateway_down_internet_unknown(self):
        self.probes.ping.side_effect = lambda ip, count=4: ping_result(count, False)
        self.probes.dns.return_value = {"ok": False}
        self.probes.dns_router.return_value = {"ok": False}
        self.router.return_value.read_all.side_effect = TimeoutError
        self.node.return_value = ("nokey", None)
        report = self.check_sample()
        self.assertEqual(report["nodes"][0]["state"], logic.BAD)
        self.assertEqual(self.hist["internet_state"], logic.GREY)
        self.assertEqual(self.hist["verdict_state"], logic.BAD)
        self.assertIn("FakeGateway", self.hist["bad"])
        self.assertNotIn("Ίντερνετ", self.hist["bad"])
        self.assertEqual(logic.uptime_pct([self.hist], datetime.fromisoformat(report["time"])), (None, 0))
        self.assertEqual(self.obs["nodes"]["office"], [None, logic.BAD])


if __name__ == "__main__":
    unittest.main()
