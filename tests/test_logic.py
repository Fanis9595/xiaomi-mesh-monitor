"""Τεστ χωρίς δίκτυο: python -I -X utf8 -m unittest discover -s tests  (από τον φάκελο Δίκτυο)"""
import datetime as dt
import hashlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from netcheck import logic, router  # noqa: E402
from netcheck.probes import is_private_mac  # noqa: E402

P = lambda got, avg, sent=4: {"got": got, "sent": sent, "avg": avg, "loss": round(100 * (sent - got) / sent)}  # noqa: E731


class NodeApis(unittest.TestCase):
    def test_no_password_leaking_endpoints(self):
        for path in list(router.NODE_APIS.values()) + list(router.READ_ONLY_APIS.values()):
            self.assertNotIn("wifi_detail", path)
            self.assertNotIn("newstatus", path)
            self.assertNotIn("set_", path)


class OneScreen(unittest.TestCase):
    ROUTERS = [{"key": "office", "name": "Γραφείο", "macs": ["CC:00:5E:00:00:32"]},
               {"key": "ax1800", "name": "Υπνοδωμάτιο", "macs": ["9C:00:5E:00:00:22"]}]

    def test_watch_pc_on_ax1800(self):
        present = {"1C:00:5E:00:00:06": {"ip": "192.0.2.212", "via": "9C:00:5E:00:00:22", "band": "καλώδιο"}}
        ok = logic.watch_state("PC παιδιών", "1C:00:5E:00:00:06", present, P(3, 6, 3), self.ROUTERS)
        self.assertEqual(ok["state"], logic.OK)
        self.assertIn("Υπνοδωμάτιο", ok["text"])
        mute = logic.watch_state("PC παιδιών", "1C:00:5E:00:00:06", present, P(0, None, 3), self.ROUTERS)
        self.assertEqual(mute["state"], logic.OK)                        # μέσα αλλά δεν απαντά σε ping: τα Windows το κόβουν, δεν είναι πρόβλημα
        self.assertNotIn("ping", mute["text"])
        gone = logic.watch_state("PC παιδιών", "1C:00:5E:00:00:06", {}, None, self.ROUTERS)
        self.assertEqual(gone["state"], logic.GREY)

    def test_mini_pc_always_on_and_fixed_ip(self):
        m, ip = "10:00:5E:00:00:02", "192.0.2.216"
        here = logic.watch_state("Mini PC", m, {m: {"ip": ip, "band": "καλώδιο"}}, None, self.ROUTERS, ip, True)
        self.assertEqual(here["state"], logic.OK)                        # δεν απαντά σε ping (firewall), αλλά είναι μέσα
        self.assertIn(ip, here["text"])
        moved = logic.watch_state("Mini PC", m, {m: {"ip": "192.0.2.40"}}, None, self.ROUTERS, ip, True)
        self.assertEqual(moved["state"], logic.WARN)                     # χάθηκε η σταθερή διεύθυνση
        self.assertIn("192.0.2.40", moved["text"])
        gone = logic.watch_state("Mini PC", m, {}, None, self.ROUTERS, ip, True)
        self.assertEqual(gone["state"], logic.BAD)                       # πρέπει να είναι πάντα ανοιχτό

    def test_mesh_signals_like_router_page(self):
        topo = {"graph": {"ip": "192.0.2.1", "leafs": [
            {"ip": "192.0.2.28", "link_type": "wireless", "signal": 1, "leafs": [
                {"ip": "192.0.2.112", "link_type": "wireless", "signal": 2}]},
            {"ip": "192.0.2.50", "link_type": "wired"}]}}
        s = logic.mesh_signals(topo)
        self.assertEqual((s["192.0.2.28"]["bars"], s["192.0.2.28"]["state"]), (2, logic.OK))   # βαθμός 1 = πληροφοριακό, όχι «αδύναμο»
        self.assertEqual(s["192.0.2.112"]["bars"], 3)
        self.assertEqual(s["192.0.2.50"]["label"], "καλώδιο")
        zero = logic.mesh_signals({"graph": {"ip": "192.0.2.1", "leafs": [
            {"ip": "192.0.2.28", "link_type": "wireless", "signal": 0}]}})
        self.assertEqual(zero["192.0.2.28"]["state"], logic.BAD)   # μόνο ο βαθμός 0 είναι πραγματικό πρόβλημα

    def test_reboot_text(self):
        self.assertIsNone(logic.reboot_text(100000))                       # πολλές μέρες πάνω: όχι επανεκκίνηση
        self.assertIn("15 λεπτά", logic.reboot_text(900))                  # μικρό uptime
        self.assertIn("1 ώρα", logic.reboot_text(3700))
        self.assertIn("23 ώρες", logic.reboot_text(86000))                 # μένει όλο το 24ωρο, όχι μόνο σε έναν έλεγχο
        self.assertIsNone(logic.reboot_text(None))

    def test_device_signal(self):
        a = {"list": [{"mac": "aa:bb:cc:dd:ee:01", "signal": 46}, {"mac": "AA:BB:CC:DD:EE:02", "signal": 136}]}
        b = {"list": [{"mac": "AA:BB:CC:DD:EE:01", "signal": 80}, {"mac": "bad", "signal": 5}]}
        s = logic.wifi_signals(a, b, None)
        self.assertEqual(s, {"AA:BB:CC:DD:EE:01": 80, "AA:BB:CC:DD:EE:02": 136})   # το καλύτερο από δύο router
        self.assertEqual(logic.device_signal(46)["bars"], 1)                        # το 4A φαίνεται 46: χαμηλό σκαλί
        self.assertEqual(logic.device_signal(46)["state"], logic.WARN)
        self.assertEqual(logic.device_signal(78)["bars"], 2)
        self.assertEqual(logic.device_signal(58)["bars"], 2)                        # TV σαλονιού: όχι «αδύναμο»
        self.assertEqual(logic.device_signal(84)["bars"], 3)
        self.assertEqual(logic.device_signal(50)["bars"], 1)
        self.assertEqual(logic.device_signal(136)["bars"], 3)
        self.assertIsNone(logic.device_signal(None))

    def test_people_and_names(self):
        people = ["Nikos", "Maria"]
        self.assertEqual(logic.person_of("Nikos 2 - iPad", people), "Nikos")
        self.assertEqual(logic.person_of("Retired Nikos 3", people), "Nikos")
        self.assertEqual(logic.person_of("nikos κινητό", people), "Nikos")
        self.assertIsNone(logic.person_of("Desk Lamp", people))
        self.assertIsNone(logic.person_of(None, people))
        dl = {"list": [{"mac": "aa:bb:cc:00:00:01", "name": "Nikos 1 - PC", "oname": "Nikolas"},
                       {"mac": "AA:BB:CC:00:00:02", "name": "iPhone", "oname": "iPhone"},     # όχι δικό μας όνομα
                       {"mac": "AA:BB:CC:00:00:03", "name": "*", "oname": ""}]}
        self.assertEqual(logic.router_names(dl), {"AA:BB:CC:00:00:01": "Nikos 1 - PC"})
        st = {"statistics": [{"mac": "AA:BB:CC:00:00:01", "download": "2500000000", "upload": "100000000"}]}
        self.assertEqual(logic.device_totals(st)["AA:BB:CC:00:00:01"], {"dl_gb": 2.5, "ul_gb": 0.1})

    def test_presence_and_uptime(self):
        now = dt.datetime(2026, 12, 13, 12, 0)
        ent = [{"t": "2026-12-13T11:50:00", "on": ["M1"]}, {"t": "2026-12-13T11:20:00", "on": ["M2"]},
               {"t": "2026-12-12T09:00:00", "on": ["M1"]}]          # πάνω από 24 ώρες πριν: έξω από τη λωρίδα
        sl = logic.presence_slots(ent, {"M1"}, now, 24, 48)
        self.assertEqual(len(sl), 48)
        self.assertTrue(sl[-1])                                     # ήταν μέσα στο τελευταίο μισάωρο
        self.assertIs(sl[-2], False)                                # έλεγξα, έλειπε
        self.assertIsNone(sl[0])                                    # δεν έλεγξα
        h = [{"time": "2026-12-13T10:00:00", "bad": []}, {"time": "2026-12-13T11:00:00", "bad": ["Ίντερνετ"]},
             {"time": "2026-12-01T10:00:00", "bad": ["Ίντερνετ"]}]  # παλιό: δεν μετράει
        self.assertEqual(logic.uptime_pct(h, now), (50.0, 2))
        self.assertEqual(logic.uptime_pct([], now), (None, 0))

    def test_node_reboot_warning(self):
        self.assertEqual(logic.node_extra({"upTime": "900", "mem": {"usage": 0.5}}), {"uptime_days": 0.0, "rebooted_min": 15, "mem": 50})
        self.assertNotIn("rebooted_min", logic.node_extra({"upTime": "796931.35"}))

    def test_watch_in_verdict(self):
        nodes = [{"name": "Γραφείο", "state": logic.OK, "text": ""}]
        w = [{"name": "Mini PC", "state": logic.WARN, "text": "πήρε άλλη IP"}]
        big, sub, color = logic.verdict(nodes, (logic.OK, ""), (logic.OK, ""), {}, w)
        self.assertEqual((big, color), ("Έλεγξε: Mini PC", logic.WARN))
        self.assertIn("άλλη IP", sub)

    def test_line_now_and_no_secrets(self):
        raw = {"status": {"wan": {"downspeed": "4496", "upspeed": "13520"}},
               "wan": {"info": {"details": {"password": "x", "username": "y"}, "ipv4": [{"ip": "1.2.3.4"}]}}}
        out = logic.router_summary(raw)
        self.assertEqual((out["now_down"], out["now_up"]), (0.0, 0.1))
        self.assertNotIn("x", [str(v) for v in out.values()])            # ο κωδικός PPPoE δεν περνάει ποτέ στη σύνοψη

    def test_jitter(self):
        from netcheck import probes
        times = iter([10.0, 14.0, 10.0])
        orig = probes.ping_once
        probes.ping_once = lambda ip, t=1000: next(times)
        try:
            self.assertEqual(probes.ping("x", 3)["jitter"], 4.0)
        finally:
            probes.ping_once = orig


class Nodes(unittest.TestCase):
    def test_states(self):
        self.assertEqual(logic.node_state(P(4, 3), True)[0], logic.OK)
        self.assertEqual(logic.node_state(P(3, 3), True)[0], logic.WARN)
        self.assertEqual(logic.node_state(P(4, 200), True)[0], logic.WARN)
        self.assertEqual(logic.node_state(P(0, None), False)[0], logic.BAD)
        self.assertEqual(logic.node_state(P(0, None), False, True)[0], logic.WARN)   # το router το βλέπει συνδεδεμένο
        self.assertEqual(logic.node_state(None, False)[0], logic.BAD)       # χαμένος επαναλήπτης δεν «περνάει» πράσινος
        self.assertEqual(logic.node_state(None, False, True)[0], logic.WARN)

    def test_chain_greys_after_break(self):
        ns = [{"name": n, "state": s, "text": ""} for n, s in
              (("Γραφείο", logic.OK), ("Κουζίνα", logic.BAD), ("Σαλόνι", logic.BAD), ("Υπνοδωμάτιο", logic.GREY))]
        out = logic.chain(ns)
        self.assertEqual([n["state"] for n in out], [logic.OK, logic.BAD, logic.GREY, logic.GREY])
        self.assertIn("Κουζίνα", out[2]["text"])

    def test_chain_ok_after_break_stays_ok(self):
        ns = [{"name": "A", "state": logic.BAD, "text": ""}, {"name": "B", "state": logic.OK, "text": ""}]
        self.assertEqual(logic.chain(ns)[1]["state"], logic.OK)


class Internet(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(logic.internet_state([P(4, 3), P(4, 9)], {"ok": True, "ms": 5}, True)[0], logic.OK)
        self.assertEqual(logic.internet_state([P(0, None), P(0, None)], {"ok": False}, True)[0], logic.BAD)
        self.assertEqual(logic.internet_state([P(0, None), P(0, None)], {"ok": False}, False)[0], logic.GREY)
        self.assertEqual(logic.internet_state([P(4, 3)], {"ok": False}, True)[0], logic.BAD)
        self.assertEqual(logic.internet_state([P(3, 3)], {"ok": True, "ms": 5}, True)[0], logic.WARN)

    def test_router_dns(self):
        yes, no, ping = {"ok": True, "ms": 5}, {"ok": False}, [P(4, 3)]
        self.assertEqual(logic.internet_state(ping, yes, True, yes)[0], logic.OK)
        self.assertEqual(logic.internet_state(ping, yes, True, no), (logic.BAD, logic.ROUTER_DNS_ERROR))
        self.assertEqual(logic.internet_state(ping, no, True, no), (logic.BAD, logic.DNS_ERROR))
        self.assertEqual(logic.internet_state(ping, no, True, yes)[0], logic.OK)     # οι συσκευές ανοίγουν σελίδες
        self.assertEqual(logic.internet_state([P(0, None)], yes, True, no)[0], logic.GREY)


class Devices(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 12, 18, 0)

    def test_private_mac(self):
        self.assertTrue(is_private_mac("16:00:5E:00:00:03"))
        self.assertTrue(is_private_mac("9e-00-5e-00-00-99"))
        self.assertFalse(is_private_mac("CC:00:5E:00:00:32"))

    def test_classify(self):
        present = {"CC:00:5E:00:00:32": {"ip": "192.0.2.1"},
                   "00:11:22:33:44:55": {"ip": "192.0.2.77"},
                   "16:00:00:00:00:01": {"ip": "192.0.2.78"},
                   "00:AA:BB:CC:DD:EE": {"ip": "192.0.2.79", "router_name": "Το ψυγείο", "renamed": True}}
        seen = {"00:11:22:33:44:55": {"first": "2026-12-01T10:00:00"}}
        res = logic.classify_devices(present, {"CC:00:5E:00:00:32": "Office"}, seen, self.now)
        self.assertEqual(len(res["known"]), 2)              # Office + μετονομασμένο στο router
        self.assertEqual(len(res["private"]), 1)
        self.assertEqual(len(res["unknown"]), 1)
        self.assertFalse(res["unknown"][0]["new"])          # το βλέπουμε από 1/12: όχι «πειρατής;» κάθε φορά
        self.assertIn("16:00:00:00:00:01", res["seen"])

    def test_broken_seen_entry(self):
        res = logic.classify_devices({"00:11:22:33:44:57": {"ip": "x"}}, {}, {"00:11:22:33:44:57": {"last": "?"}}, self.now)
        self.assertTrue(res["unknown"][0]["new"])

    def test_new_unknown(self):
        res = logic.classify_devices({"00:11:22:33:44:56": {"ip": "x"}}, {}, {}, self.now)
        self.assertTrue(res["unknown"][0]["new"])

    def test_router_devices(self):
        raw = {"list": [{"mac": "aa:bb:cc:dd:ee:ff", "name": "Kitchen TV", "oname": "android-123", "ip": [{"ip": "192.0.2.9"}], "online": 1},
                        {"mac": "11:22:33:44:55:66", "name": "", "oname": "iPhone", "ip": [], "online": 0},
                        {"mac": "bad"}]}
        out = logic.router_devices(raw)
        self.assertEqual(list(out), ["AA:BB:CC:DD:EE:FF"])
        self.assertTrue(out["AA:BB:CC:DD:EE:FF"]["renamed"])


class Verdict(unittest.TestCase):
    def nodes(self, *states):
        return [{"name": f"R{i}", "state": s, "text": ""} for i, s in enumerate(states)]

    def test_order(self):
        ok_i, ok_ha = (logic.OK, ""), (logic.OK, "")
        self.assertEqual(logic.verdict(self.nodes(logic.OK, logic.OK), ok_i, ok_ha, {})[2], logic.OK)
        self.assertIn("κύριο router", logic.verdict(self.nodes(logic.BAD), (logic.GREY, ""), ok_ha, {})[0])
        self.assertIn("ίντερνετ", logic.verdict(self.nodes(logic.OK), (logic.BAD, "δεν υπάρχει ίντερνετ"), ok_ha, {})[0])
        self.assertIn("R1", logic.verdict(self.nodes(logic.OK, logic.BAD), ok_i, ok_ha, {})[0])
        self.assertIn("άγνωστη", logic.verdict(self.nodes(logic.OK), ok_i, ok_ha, {"unknown": [{"new": True}]})[0])
        self.assertEqual(logic.verdict(self.nodes(logic.OK), ok_i, (logic.BAD, ""), {})[2], logic.WARN)

    def test_new_device_does_not_hide_router_problem(self):
        ok, new = (logic.OK, ""), {"unknown": [{"new": True}]}
        self.assertIn("R1", logic.verdict(self.nodes(logic.OK, logic.WARN), ok, (logic.BAD, ""), new)[1])
        ns = self.nodes(logic.OK, logic.OK)
        ns[1]["sig"] = {"state": logic.BAD, "label": "πρόβλημα"}
        self.assertIn("mesh", logic.verdict(ns, ok, (logic.BAD, ""), new)[0])
        ns = self.nodes(logic.OK, logic.WARN)
        ns[1]["reboot"] = "έκανε επανεκκίνηση"                   # η επανεκκίνηση δεν κρύβει νέα άγνωστη συσκευή
        self.assertIn("άγνωστη", logic.verdict(ns, ok, ok, new)[0])


class Extras(unittest.TestCase):
    def test_speed_state(self):
        self.assertEqual(logic.speed_state({"ok": True, "down": 300, "up": 160}, 340, 175), logic.OK)
        self.assertEqual(logic.speed_state({"ok": True, "down": 300, "up": 90}, 340, 175), logic.WARN)
        self.assertEqual(logic.speed_state({"ok": True, "down": 50, "up": 160}, 340, 175), logic.BAD)
        self.assertEqual(logic.speed_state({"ok": False}, 340, 175), logic.BAD)

    def test_via_and_duration(self):
        routers = [{"name": "Γραφείο", "macs": ["CC:00:5E:00:00:32"]}, {"name": "Κουζίνα", "macs": ["50:00:5E:00:00:0F"]}]
        self.assertEqual(logic.via_name(None, routers), "Γραφείο")
        self.assertEqual(logic.via_name("50:00:5E:00:00:0F", routers), "Κουζίνα")
        self.assertEqual(logic.via_name("11:11:11:11:11:11", routers), "άλλο router")
        self.assertEqual(logic.duration(90061), "1 μέρ. 1 ώρ.")
        self.assertEqual(logic.duration(3700), "1 ώρ. 1 λεπ.")
        self.assertEqual(logic.duration(0), "")

    def test_router_devices_band_parent(self):
        out = logic.router_devices({"list": [{"mac": "D4:00:5E:00:00:34", "name": "U", "oname": "MiWiFi", "type": 2, "isap": 8,
                                              "parent": "50:00:5E:00:00:0F", "ip": [{"ip": "192.0.2.112"}],
                                              "statistics": {"online": "785489"}, "online": 1}]})
        d = out["D4:00:5E:00:00:34"]
        self.assertEqual((d["band"], d["via"], d["online_s"], d["is_ap"]), ("5G", "50:00:5E:00:00:0F", 785489, True))


class RouterLogin(unittest.TestCase):
    def test_hash_matches_router_page_js(self):
        # ίδιο με τη σελίδα: SHA256(nonce + SHA256(pwd + key).hex).hex
        key, nonce, pw = "a" * 32, "0_30:00:5E:00:00:09_1765550000_42", "δοκιμή-όχι-πραγματικός"
        inner = hashlib.sha256((pw + key).encode()).hexdigest()
        self.assertEqual(router.password_hash(pw, key, nonce, True), hashlib.sha256((nonce + inner).encode()).hexdigest())
        self.assertEqual(len(router.password_hash(pw, key, nonce, False)), 40)

    def test_parse_page(self):
        html = "var Encrypt = {\n key: 'a2ffa5c9be07488bbb04a3a47d3c5f6a',\n var deviceId = '30:00:5E:00:00:09';"
        self.assertEqual(router.parse_login_page(html), ("a2ffa5c9be07488bbb04a3a47d3c5f6a", "30:00:5E:00:00:09"))
        with self.assertRaises(router.RouterError):
            router.parse_login_page("<html></html>")

    def test_nonce(self):
        self.assertTrue(router.make_nonce("x", 100).startswith("0_x_100_"))

    def test_summary_tolerant(self):
        self.assertEqual(logic.router_summary(None), {})
        s = logic.router_summary({"status": {"cpu": {"load": "0.12"}, "mem": {"usage": 0.4}, "upTime": "600000"},
                                  "wan": {"info": {"ipv4": [{"ip": "1.2.3.4"}]}}, "update": {"needUpdate": 0}})
        self.assertEqual((s["cpu"], s["mem"], s["uptime_days"], s["wan_ip"], s["update"]), (12, 40, 6, "1.2.3.4", False))


if __name__ == "__main__":
    unittest.main()
