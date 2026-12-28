"""Έλεγχοι με συνθετικά δεδομένα και προσωρινά αρχεία, χωρίς δίκτυο."""
import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diktyo  # noqa: E402
from netcheck import logic, run  # noqa: E402

NOW = dt.datetime(2026, 12, 16, 12)
MAC = "02:00:00:00:00:AA"


def ago(minutes):
    return (NOW - dt.timedelta(minutes=minutes)).isoformat()


class Measurements(unittest.TestCase):
    def test_explicit_and_legacy_results(self):
        samples = [{"time": ago(i), "internet_state": s, "bad": []}
                   for i, s in enumerate(("ok", "warn", "bad", "grey"), 1)]
        samples += [{"time": ago(5), "bad": []}, {"time": ago(6), "bad": ["Ίντερνετ"]}]
        self.assertEqual(logic.uptime_pct(samples, NOW), (60.0, 5))

    def test_unknown_and_future_are_not_successes(self):
        samples = [{"time": ago(1), "internet_state": "grey"},
                   {"time": ago(-1), "internet_state": "ok"}]
        self.assertEqual(logic.uptime_pct(samples, NOW), (None, 0))

    def test_before_window_is_not_first_slot(self):
        samples = [{"t": ago(24 * 60 + 1), "on": [MAC]}]
        self.assertEqual(logic.presence_slots(samples, {MAC}, NOW), [None] * 48)

    def test_partial_scan_only_confirms_presence(self):
        samples = [{"t": ago(5), "on": [MAC], "partial": True}]
        self.assertIsNone(logic.presence_slots(samples, {"other"}, NOW)[-1])
        self.assertIs(logic.presence_slots(samples, {MAC}, NOW)[-1], True)


class LocalFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(run, "DATA", self.root))
        self.enterContext(patch.object(run, "HISTORY", self.root / "history.jsonl"))
        self.enterContext(patch.object(run, "CONFIG", self.root / "known.json"))

    def test_retention_uses_dates(self):
        rows = [{"time": ago(m), "bad": []} for m in [8 * 1440, *range(10070, 0, -10)]]
        run.HISTORY.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        latest = {"time": ago(0), "bad": []}
        run.append_history(latest)
        saved = [json.loads(s) for s in run.HISTORY.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(saved, rows[1:] + [latest])

    def test_missing_config_stays_missing(self):
        with self.assertRaises(ValueError):
            run.set_known_name(MAC, "Test")
        self.assertFalse(run.CONFIG.exists())

    def test_unusable_config_is_preserved(self):
        for raw in (b'{"routers":', b'{"devices": {}}', b'{"routers": []}'):
            with self.subTest(raw=raw):
                run.CONFIG.write_bytes(raw)
                with self.assertRaises(ValueError):
                    run.set_known_name(MAC, "Test")
                self.assertEqual(run.CONFIG.read_bytes(), raw)

    def test_valid_config_keeps_routers(self):
        cfg = {"routers": [{"key": "office", "name": "Test"}]}
        run.CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
        run.set_known_name(MAC, "Tablet")
        saved = json.loads(run.CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(saved["routers"], cfg["routers"])
        self.assertEqual(saved["devices"][MAC], "Tablet")


class Verdict(unittest.TestCase):
    def setUp(self):
        self.nodes = [{"key": "office", "name": "Test", "state": logic.OK, "text": ""}]
        self.ok = (logic.OK, "")

    def test_incomplete_or_degraded(self):
        for net, ha in (((logic.GREY, ""), self.ok), (self.ok, (logic.WARN, ""))):
            with self.subTest(net=net, ha=ha):
                self.assertNotEqual(logic.verdict(self.nodes, net, ha, {})[2], logic.OK)

    def test_dns_failure_with_successful_ping(self):
        net = logic.internet_state([{"sent": 10, "got": 10, "avg": 12}], {"ok": False}, True)
        title, detail, state = logic.verdict(self.nodes, net, self.ok, {})
        self.assertNotEqual(state, logic.OK)
        self.assertIn("DNS", (title + detail).upper())
        self.assertNotIn("δεν υπάρχει ίντερνετ", title.lower())
        self.assertNotIn("φταίει η γραμμή", detail.lower())

    def test_mesh_signal_problem(self):
        self.nodes.append({"key": "node", "name": "Node", "state": logic.OK, "text": "",
                           "sig": {"state": logic.BAD, "label": "σήμα: πρόβλημα", "bars": 1}})
        self.assertNotEqual(logic.verdict(self.nodes, self.ok, self.ok, {})[2], logic.OK)


class RoutersApart(unittest.TestCase):
    """18/12: τα router σε δική τους καρτέλα."""
    dv = {"known": [{"name": "TV", "is_router": False}, {"name": "Kitchen router", "is_router": True, "router_key": "kitchen"}],
          "unknown": [{"name": "", "is_router": False, "new": True}], "private": [{"name": "", "is_router": False}],
          "offline": [{"name": "Παλιό"}]}

    def rows(self, key):
        fake = type("F", (), {"filter": key})()
        return [i["name"] for i, _ in diktyo.Dash.device_rows(fake, self.dv)]

    def test_all_has_no_routers_and_loses_nothing(self):
        self.assertEqual(sorted(self.rows("all")), ["", "", "TV"])
        self.assertEqual(self.rows("router"), ["Kitchen router"])
        self.assertEqual(self.rows("off"), ["Παλιό"])

    def test_old_snapshot_without_flag(self):
        fake = type("F", (), {"filter": "all"})()
        self.assertEqual(len(diktyo.Dash.device_rows(fake, {"known": [{"name": "A"}]})), 1)


if __name__ == "__main__":
    unittest.main()
