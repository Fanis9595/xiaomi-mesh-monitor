"""Συνθετικές μετρήσεις σε προσωρινό φάκελο, χωρίς δίκτυο."""
from datetime import datetime, timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netcheck import observations as obs  # noqa: E402

NOW = datetime(2026, 12, 16, 15, 5)
MAC = "02:00:00:00:00:AA"


def ago(minutes):
    return (NOW - timedelta(minutes=minutes)).isoformat()


class Samples(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd()))
        self.path = Path(root) / "data" / "signals.jsonl"

    def test_only_required_fields(self):
        report = {"time": ago(0), "password": "forbidden", "devices": {
            "known": [{"mac": "02:00:00:00:00:00", "is_router": True},
                      {"mac": MAC.lower(), "name": "forbidden", "ip": "192.0.2.1",
                       "via_key": "test", "signal": "70"}],
            "unknown": [{"mac": "02:00:00:00:00:01"}],
            "private": [{"mac": "02:00:00:00:00:02", "signal": 0}],
            "offline": [{"mac": "02:00:00:00:00:03", "signal": 12}]},
            "nodes": [{"key": "test", "name": "forbidden", "state": "ok",
                       "sig": {"state": "warn", "label": "forbidden"}}]}
        obs.append(self.path, report)
        self.assertEqual(obs.tail(self.path), [{"time": ago(0), "devices": {
            MAC: ["test", 70], "02:00:00:00:00:01": [None, None],
            "02:00:00:00:00:02": [None, None]}, "nodes": {"test": ["warn", "ok"]}}])

    def test_retention_and_duplicate_timestamp(self):
        self.assertEqual(obs.tail(self.path), [])
        for minutes in (10081, 10080, 5, 0, 0):
            obs.append(self.path, {"time": ago(minutes)})
        with self.path.open("ab") as f:
            f.write(b"null\n[1]\n{}\n\xff\n{")
        self.assertEqual([r["time"] for r in obs.tail(self.path)], [ago(10080), ago(5), ago(0)])

    def test_replace_failure_preserves_previous_data(self):
        obs.append(self.path, {"time": ago(5)})
        before = self.path.read_bytes()
        with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            obs.append(self.path, {"time": ago(0)})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_signal_and_association_changes(self):
        samples = [(1441, "old", 9), (1440, "a", 55), (80, None, 56), (60, "b", None),
                   (15, "b", 0), (0, "a", 80), (-1, "future", 150)]
        for m, via, value in samples:
            obs.append(self.path, {"time": ago(m), "devices": {"private": [
                {"mac": MAC, "via_key": via, "signal": value}]}})
        rows = obs.tail(self.path)
        self.assertEqual(obs.signal_stats(reversed(rows), MAC.lower(), NOW), {
            "n": 3, "weak": 1, "min": 55, "max": 80, "changes": 2,
            "switches": [(ago(0), "b", "a"), (ago(60), "a", "b")]})
        self.assertEqual(obs.signal_stats(rows, MAC, NOW, hours=1)["n"], 1)
        self.assertEqual(obs.signal_stats(rows, "other", NOW), {
            "n": 0, "weak": 0, "min": None, "max": None, "changes": 0, "switches": []})

    def test_missing_offline_and_weak_are_distinct(self):
        samples = [(1441, "ok", "bad"), (80, "ok", "ok"), (70, "warn", "bad"),
                   (60, "ok", "warn"), (50, "ok", None), (40, "bad", None), (10, "grey", None)]
        for m, state, signal in samples:
            obs.append(self.path, {"time": ago(m), "nodes": [
                {"key": "node", "state": state, "sig": {"state": signal} if signal else None}]})
        rows = obs.tail(self.path)
        self.assertEqual(obs.mesh_stats(rows, "node", NOW), {"n": 3, "weak": 2, "missing": 1, "bad": 1})
        self.assertEqual(obs.mesh_stats(rows, "node", NOW, hours=1)["n"], 1)
        self.assertEqual(obs.mesh_stats(rows, "absent", NOW), {"n": 0, "weak": 0, "missing": 0, "bad": 0})


if __name__ == "__main__":
    unittest.main()
