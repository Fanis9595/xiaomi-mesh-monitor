"""Ειδοποίηση στο κινητό: στέλνει μία φορά, μόνο για άγνωστες, και ΜΟΝΟ στο σωστό Home Assistant."""
import datetime as dt
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from netcheck import notify, run  # noqa: E402

CFG = {"home_assistant": "192.0.2.72", "home_assistant_mac": "08:00:5E:00:00:01", "ha_notify": "mobile_app_iphone"}
NEW = {"mac": "DC:00:5E:00:00:35", "name": "ESP_ABCDEF", "ip": "192.0.2.221", "band": "2.4G", "via_name": "Γραφείο", "new": True}


def report(ha_mac="08:00:5E:00:00:01", unknown=(NEW,)):
    return {"devices": {"known": [{"mac": ha_mac, "ip": "192.0.2.72", "name": "HomeAssistant"}],
                        "unknown": list(unknown),
                        "private": [{"mac": "76:00:5E:00:00:18", "ip": "192.0.2.23", "name": "iPhone"}]}}


class Notify(unittest.TestCase):
    def test_safe_host_only_with_right_mac(self):
        self.assertEqual(notify.safe_host(report(), CFG), "192.0.2.72")
        self.assertIsNone(notify.safe_host(report(ha_mac="02:11:22:33:44:55"), CFG))   # κάποιος άλλος πήρε την IP
        self.assertIsNone(notify.safe_host({"devices": {}}, CFG))                       # δεν φάνηκε καθόλου

    def test_pending_skips_sent_and_private(self):
        now = dt.datetime(2026, 12, 28, 9)
        self.assertEqual([d["mac"] for d in notify.pending(report(), {}, now)], ["DC:00:5E:00:00:35"])
        self.assertEqual(notify.pending(report(), {"DC:00:5E:00:00:35": now.isoformat()}, now), [])

    def test_prune_forgets_after_30_days(self):
        now = dt.datetime(2026, 12, 28)
        sent = {"A": (now - dt.timedelta(days=31)).isoformat(), "B": (now - dt.timedelta(days=2)).isoformat(), "C": "χάλια"}
        self.assertEqual(list(notify.prune(sent, now)), ["B"])

    def test_message(self):
        text = notify.message([NEW])
        self.assertIn("ESP_ABCDEF (Γραφείο, 2.4G, 192.0.2.221)", text)

    def test_send_refuses_other_services(self):
        with self.assertRaises(notify.NotifyError):
            notify.send("192.0.2.72", "x", "turn_off_everything", "γεια")


class NotifyNew(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.tmp.name)
        tok = d / "ha_token.bin"
        tok.write_bytes(b"x")
        self.patches = [mock.patch.object(run, "HA_TOKEN", tok), mock.patch.object(run, "NOTIFIED", d / "notified.json"),
                        mock.patch.object(run, "read_config", return_value=dict(CFG)),
                        mock.patch.object(run.secret, "load", return_value="κλειδί")]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_sends_once(self):
        with mock.patch.object(notify, "send") as send:
            self.assertIsNone(run.notify_new(report()))
            self.assertIsNone(run.notify_new(report()))
        send.assert_called_once()
        self.assertEqual(send.call_args[0][:3], ("192.0.2.72", "κλειδί", "mobile_app_iphone"))

    def test_wrong_mac_no_send(self):
        with mock.patch.object(notify, "send") as send:
            self.assertIn("δεν έστειλα", run.notify_new(report(ha_mac="02:11:22:33:44:55")))
        send.assert_not_called()

    def test_error_retries_next_time(self):
        with mock.patch.object(notify, "send", side_effect=notify.NotifyError("το Home Assistant δεν απάντησε")):
            self.assertIn("δεν απάντησε", run.notify_new(report()))
        with mock.patch.object(notify, "send") as send:
            run.notify_new(report())
        send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
