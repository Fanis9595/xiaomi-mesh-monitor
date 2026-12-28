"""Από τα «ωμά» αποτελέσματα στο τι βλέπει ο χρήστης: πράσινο / πορτοκαλί / κόκκινο / γκρι και μία φράση.
Καθαρές συναρτήσεις (χωρίς δίκτυο), για να ελέγχονται με τεστ."""
from __future__ import annotations

import datetime as dt

from .probes import is_private_mac, norm_mac

OK, WARN, BAD, GREY = "ok", "warn", "bad", "grey"
NEW_HOURS = 24          # μια άγνωστη συσκευή μένει «πειρατής;» (πορτοκαλί) για 24 ώρες από την πρώτη φορά


# ---------- router (αλυσίδα mesh) ----------
def node_state(p: dict | None, in_arp: bool, router_says: bool | None = None) -> tuple[str, str]:
    """Κατάσταση ενός router από ping (4 φορές), ARP και (αν υπάρχει) από το ίδιο το κύριο router."""
    if p is None:
        if router_says:
            return WARN, "το router το βλέπει, αλλά δεν το βρήκα"
        return BAD, "δεν βρέθηκε στο δίκτυο"
    got, avg = p["got"], p["avg"]
    if got == 0:
        if router_says or in_arp:
            return WARN, "δεν απαντά στο ping, αλλά είναι συνδεδεμένο"
        return BAD, "δεν απαντά"
    if got < p["sent"]:
        return WARN, f"χάνει λίγα ({p['loss']}%) · {fmt_ms(avg)}"
    if avg is not None and avg > 150:
        return WARN, f"αργεί · {fmt_ms(avg)}"
    return OK, f"απαντά · {fmt_ms(avg)}"


def chain(nodes: list[dict]) -> list[dict]:
    """Αν πέσει ένας κρίκος, όσοι είναι μετά γκριζάρουν: ένα πρόβλημα φαίνεται μία φορά, όχι τρεις."""
    out, failures = [], {}
    previous = None
    for i, n in enumerate(nodes):
        n = dict(n)
        key = n.get("key", i)
        parent = n.get("parent") or previous
        broken_by = failures.get(parent)
        if broken_by and n["state"] in (BAD, GREY):
            n["state"], n["text"] = GREY, f"εξαρτάται από: {broken_by}"
            failures[key] = broken_by
        elif n["state"] == BAD:
            failures[key] = n["name"]
        out.append(n)
        previous = key
    return out


def fmt_ms(ms) -> str:
    if ms is None:
        return "—"
    return "<1 ms" if ms < 1 else f"{ms:.0f} ms"


# ---------- ίντερνετ ----------
DNS_ERROR = "οι εξωτερικές διευθύνσεις IP απαντούν, αλλά ο έλεγχος DNS απέτυχε"
ROUTER_DNS_ERROR = "το DNS του router δεν απαντά"


def internet_state(pings: list[dict], dns: dict, gateway_ok: bool, router_dns: dict | None = None) -> tuple[str, str]:
    """router_dns: το DNS που χρησιμοποιούν στην πράξη οι συσκευές. Αν μετρήθηκε, αυτό κρίνει αν ανοίγουν σελίδες."""
    public_ok = bool(dns.get("ok"))
    if router_dns is not None and (router_dns.get("ok") or public_ok):
        dns = router_dns
    best = [p for p in pings if p["got"] > 0]
    if not best:
        if not gateway_ok:
            return GREY, "εξαρτάται από το κύριο router"
        if dns.get("ok") or public_ok:
            return GREY, "DNS OK, χωρίς απάντηση ping"
        return BAD, "οι έλεγχοι ping και DNS απέτυχαν"
    avg = max(best, key=lambda p: (p["got"], -p["avg"]))["avg"]
    lossy = any(p["got"] < p["sent"] for p in pings)
    if not dns.get("ok"):
        return BAD, ROUTER_DNS_ERROR if public_ok else DNS_ERROR
    if lossy or avg > 60 or (dns.get("ms") or 0) > 1000:
        return WARN, f"λίγο αργό · {fmt_ms(avg)}"
    return OK, f"γρήγορο · {fmt_ms(avg)}"


def speed_state(r: dict, down_plan, up_plan) -> str:
    """Πράσινο αν παίρνεις ≥70% της γραμμής, πορτοκαλί ≥40%, αλλιώς κόκκινο. Μετράει από το PC με καλώδιο."""
    if not r.get("ok"):
        return BAD
    ratios = [r[k] / p for k, p in (("down", down_plan), ("up", up_plan)) if r.get(k) is not None and p]
    if not ratios:
        return OK
    worst = min(ratios)
    return OK if worst >= 0.7 else WARN if worst >= 0.4 else BAD


# ---------- συσκευές ----------
def classify_devices(present: dict[str, dict], known: dict[str, str], seen: dict[str, dict],
                     now: dt.datetime) -> dict:
    """present: {MAC: {"ip", "router_name"(προαιρετικό), "renamed"(bool)}}
    Επιστρέφει λίστες: known, unknown (με «new»), private, και ενημερωμένο seen."""
    known_n = {norm_mac(k): v for k, v in known.items() if not k.startswith("_")}
    res = {"known": [], "unknown": [], "private": [], "seen": dict(seen)}
    for mac, info in sorted(present.items()):
        mac = norm_mac(mac)
        rec = dict(res["seen"].get(mac) or {})
        try:
            dt.datetime.fromisoformat(rec.get("first", ""))
        except (TypeError, ValueError):
            rec["first"] = now.isoformat(timespec="seconds")
        rec["last"] = now.isoformat(timespec="seconds")
        if info.get("router_name"):
            rec["name"] = info["router_name"]
        res["seen"][mac] = rec
        name = known_n.get(mac) or (info.get("router_name") if info.get("renamed") else None)
        item = {"mac": mac, "ip": info.get("ip"), "name": name or info.get("router_name") or "",
                "first": rec["first"], "via": info.get("via"), "band": info.get("band"), "online_s": info.get("online_s", 0),
                "down": info.get("down", 0), "up": info.get("up", 0), "signal": info.get("signal"),
                "dl_gb": info.get("dl_gb"), "ul_gb": info.get("ul_gb")}
        if name:
            res["known"].append(item)
        elif is_private_mac(mac):
            res["private"].append(item)
        else:
            first = dt.datetime.fromisoformat(rec["first"])
            item["new"] = (now - first) <= dt.timedelta(hours=NEW_HOURS)
            res["unknown"].append(item)
    res["unknown"].sort(key=lambda i: (not i.get("new"), i["first"]))
    return res


# ---------- στοιχεία από το router ----------
def router_devices(devlist: dict | None) -> dict[str, dict]:
    """Από το api/misystem/devicelist: {MAC: {ip, router_name, renamed, via}} μόνο όσων είναι online."""
    out: dict[str, dict] = {}
    for d in (devlist or {}).get("list", []) or []:
        mac = norm_mac(str(d.get("mac") or ""))
        if len(mac) != 17:
            continue
        ips = d.get("ip") or []
        ip = next((i.get("ip") for i in ips if isinstance(i, dict) and i.get("ip")), None)
        online = d.get("online")
        if online in (0, "0", False) and not ip:
            continue
        name, oname = str(d.get("name") or "").strip(), str(d.get("oname") or "").strip()
        try:
            since = int(float((d.get("statistics") or {}).get("online") or 0))
        except (TypeError, ValueError):
            since = 0
        sp = next((i for i in ips if isinstance(i, dict)), {})
        try:                                   # κίνηση αυτή τη στιγμή (bytes/s → Mbps), για το «τώρα» της γραμμής
            down, up = float(sp.get("downspeed") or 0) * 8 / 1e6, float(sp.get("upspeed") or 0) * 8 / 1e6
        except (TypeError, ValueError):
            down = up = 0.0
        out[mac] = {"down": round(down, 2), "up": round(up, 2),
                    "ip": ip, "router_name": name or oname, "renamed": name not in ("", "*") and name != oname,
                    "via": norm_mac(str(d.get("parent") or "")) or None, "band": BAND.get(d.get("type")),
                    "online_s": since, "is_ap": bool(d.get("isap"))}
    return out


BAND = {0: "καλώδιο", 1: "2.4G", 2: "5G", 3: "επισκέπτες"}


def via_name(via_mac: str | None, routers: list[dict]) -> str:
    """Από ποιο router συνδέεται: κενό parent = το κύριο router."""
    if not via_mac:
        return routers[0]["name"] if routers else ""
    for r in routers:
        if via_mac in [norm_mac(m) for m in r.get("macs", [])]:
            return r["name"]
    return "άλλο router"


def assign_link(item, routers, radios, reported, wired_key=None):
    """Διατήρησε την πηγή της σύνδεσης. Ποτέ σήμα από άλλον κόμβο."""
    mac = item["mac"]
    names = {r["key"]: r["name"] for r in routers}
    parents = {norm_mac(m): r["key"] for r in routers for m in r.get("macs", [])}
    readings = {k: values[mac] for k, values in radios.items() if k in names and mac in values}
    parent = item.get("via")
    key, source = None, "χωρίς στοιχεία κόμβου"
    if wired_key in names:
        item["band"] = "καλώδιο"
        key, source = wired_key, "δηλωμένο καλώδιο"
    elif parent in parents:
        key, source = parents[parent], "αναφορά κύριου router"
    elif len(readings) == 1:
        key, source = next(iter(readings)), "λίστα Wi-Fi του κόμβου"
    elif reported and not parent and not readings and item.get("band"):
        key, source = routers[0]["key"], "εκτίμηση από τη λίστα του router"
    elif len(readings) > 1:
        source = "αναφορά από πολλούς κόμβους"
    signal = None if item.get("band") == "καλώδιο" or item.get("is_router") else readings.get(key)
    if key and readings and key not in readings and item.get("band") != "καλώδιο":
        source += " · ασυμφωνία σήματος"
    item.update(via_key=key, via_name=names.get(key, ""), via_source=source, signal=signal)


def mesh_parents(topo, routers):
    """Μόνο απευθείας συνδέσεις γνωστών κόμβων από το τρέχον γράφημα."""
    keys = {r["ip"]: r["key"] for r in routers if r.get("ip")}
    parents = {}

    def walk(node, previous=None):
        if not isinstance(node, dict):
            return
        key = keys.get(node.get("ip"))
        if key and previous and key != previous:
            parents[key] = previous
        for child in node.get("leafs") or []:
            walk(child, key)

    walk((topo or {}).get("graph"))
    return parents


def duration(seconds: int) -> str:
    if not seconds:
        return ""
    d, h, m = seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60
    return f"{d} μέρ. {h} ώρ." if d else (f"{h} ώρ. {m} λεπ." if h else f"{m} λεπ.")


def router_summary(raw: dict | None) -> dict:
    """Λίγα, κατανοητά στοιχεία από status / wan / update. Ό,τι λείπει, απλώς δεν δείχνεται."""
    if not raw:
        return {}
    s, out = raw.get("status") or {}, {}
    for key, part, field in (("cpu", "cpu", "load"), ("mem", "mem", "usage")):
        v = pct((s.get(part) or {}).get(field))
        if v is not None:
            out[key] = v
    try:
        out["uptime_days"] = int(float(s.get("upTime")) // 86400)
    except (TypeError, ValueError):
        pass
    # κίνηση της γραμμής αυτή τη στιγμή (bytes/s → Mbps), από το status του router
    for key, field in (("now_down", "downspeed"), ("now_up", "upspeed")):
        try:
            out[key] = round(float((s.get("wan") or {}).get(field)) * 8 / 1e6, 1)
        except (TypeError, ValueError):
            pass
    w = raw.get("wan") or {}
    info = w.get("info") or {}
    ipv4 = info.get("ipv4") or []
    if ipv4 and isinstance(ipv4[0], dict):
        out["wan_ip"] = ipv4[0].get("ip")
    if "uptime" in info:
        try:
            out["wan_up_days"] = int(float(info["uptime"]) // 86400)
        except (TypeError, ValueError):
            pass
    u = raw.get("update") or {}
    if "needUpdate" in u:
        out["update"] = bool(u.get("needUpdate"))
    return out


def watch_state(name: str, mac: str, present: dict, ping: dict | None, routers: list[dict],
                fixed_ip: str | None = None, always_on: bool = False) -> dict:
    """Συσκευή «υπό παρακολούθηση» (π.χ. ένα PC, ένα Mini PC): είναι μέσα; απαντά; από πού;
    fixed_ip: η σταθερή διεύθυνση που κρατάει το router (αν πάρει άλλη → πορτοκαλί).
    always_on: πρέπει να είναι πάντα ανοιχτό (αν λείπει → κόκκινο, όχι γκρι)."""
    mac = probes_norm(mac)
    info = present.get(mac)
    out = {"name": name, "mac": mac}
    if not info:
        if always_on:
            out.update(state=BAD, text="λείπει από το δίκτυο (πρέπει να είναι πάντα ανοιχτό)")
        else:
            out.update(state=GREY, text="δεν είναι συνδεδεμένο τώρα (ή είναι κλειστό)")
        return out
    out["ip"] = info.get("ip")
    if fixed_ip and out["ip"] and out["ip"] != fixed_ip:
        out.update(state=WARN, text=f"πήρε άλλη IP ({out['ip']} αντί για {fixed_ip}): έλεγξε τη σταθερή διεύθυνση")
        return out
    via = via_name(info.get("via"), routers) if info.get("via") is not None or info.get("band") else ""
    where = ", ".join(x for x in (via, info.get("band") or "") if x)          # π.χ. «Σαλόνι, καλώδιο»
    if ping and ping.get("got"):
        out.update(state=OK, text=f"απαντά · {fmt_ms(ping['avg'])}" + (f" · {where}" if where else ""))
    else:
        # τα Windows συχνά κόβουν το ping (τείχος προστασίας): δεν το λέμε «χαλασμένο» μόνο γι' αυτό
        out.update(state=OK, text="συνδεδεμένο" + (f" · {where}" if where else ""))   # τα Windows κόβουν το ping: δεν είναι πρόβλημα
    if fixed_ip and out["state"] == OK:
        out["text"] += f" · {fixed_ip}"
    return out


def mesh_signals(topo: dict | None) -> dict[str, dict]:
    """Σήμα κάθε κόμβου mesh από το topo_graph του Office, με την κλίμακα της ίδιας της σελίδας του router:
    ασύρματο 0 = πρόβλημα, 1 = μέτριο (πληροφοριακό), 2 = καλό· ενσύρματο = καλώδιο. {IP: {bars 1-3, label, state}}"""
    out: dict[str, dict] = {}

    def walk(n):
        if not isinstance(n, dict):
            return
        ip, lt, sig = n.get("ip"), n.get("link_type"), n.get("signal")
        if ip and lt == "wired":
            out[ip] = {"bars": 3, "label": "καλώδιο", "state": OK}
        elif ip and lt == "wireless" and sig in (0, 1, 2):
            # Ο «βαθμός» 0/1/2 της Xiaomi ΔΕΝ είναι μέτρηση σήματος σε dBm: δίνει «1» ακόμη κι όταν η ζεύξη
            # είναι δυνατή (−48 dBm). Μόνο το 0 είναι πραγματικό πρόβλημα. Το 1 ΔΕΝ βάφει πορτοκαλί (17/12).
            out[ip] = {0: {"bars": 1, "label": "σύνδεση mesh: πρόβλημα", "state": BAD},
                       1: {"bars": 2, "label": "σύνδεση mesh: βαθμός 1/2", "state": OK},
                       2: {"bars": 3, "label": "σύνδεση mesh: καλή (2/2)", "state": OK}}[sig]
        for leaf in n.get("leafs") or []:
            walk(leaf)
    walk((topo or {}).get("graph"))
    return out


# το router απάντησε αλλά δεν έδωσε βαθμό για αυτόν τον κόμβο: γκρι, ούτε πράσινο ούτε συναγερμός
NO_MESH = {"bars": 0, "label": "χωρίς μέτρηση mesh", "state": GREY}


def wifi_signals(*lists: dict | None) -> dict[str, int]:
    """{MAC: σήμα} από τα wifi_connect_devices όλων των router (αν φαίνεται σε δύο, κρατάμε το καλύτερο)."""
    out: dict[str, int] = {}
    for wcd in lists:
        for d in (wcd or {}).get("list", []) or []:
            try:
                mac, sig = norm_mac(str(d.get("mac") or "")), int(d.get("signal"))
            except (TypeError, ValueError):
                continue
            if len(mac) == 17 and sig > 0:
                out[mac] = max(sig, out.get(mac, 0))
    return out


def device_totals(stat: dict | None) -> dict[str, dict]:
    """{MAC: {dl_gb, ul_gb}} από το devices_statistics (σύνολο όσο το θυμάται το router)."""
    out: dict[str, dict] = {}
    for s in (stat or {}).get("statistics", []) or []:
        try:
            mac = norm_mac(str(s.get("mac") or ""))
            out[mac] = {"dl_gb": round(int(s.get("download") or 0) / 1e9, 2), "ul_gb": round(int(s.get("upload") or 0) / 1e9, 2)}
        except (TypeError, ValueError):
            continue
    return out


def router_names(devall: dict | None) -> dict[str, str]:
    """{MAC: όνομα} για όσες συσκευές (και παλιές) ο χρήστης έχει ονομάσει μέσα στο router."""
    out: dict[str, str] = {}
    for d in (devall or {}).get("list", []) or []:
        mac = norm_mac(str(d.get("mac") or ""))
        name, oname = str(d.get("name") or "").strip(), str(d.get("oname") or "").strip()
        if len(mac) == 17 and name and name not in ("*", mac) and name != oname:
            out[mac] = name
    return out


def person_of(name: str | None, people: list[str]) -> str | None:
    """«Nikos 2 - iPad» → «Nikos», αν ο Nikos είναι στη λίστα ατόμων."""
    first = (name or "").replace("-", " ").split()
    for p in people:
        if first and first[0].lower() == p.lower():
            return p
    for p in people:                               # π.χ. «Retired Nikos 3»
        if p.lower() in [w.lower() for w in first]:
            return p
    return None


def presence_slots(entries: list[dict], macs: set[str], now: dt.datetime, hours: int = 24, slots: int = 48) -> list[bool | None]:
    """Λωρίδα παρουσίας: για κάθε κομμάτι χρόνου True (ήταν μέσα), False (έλεγξα, δεν ήταν), None (δεν έλεγξα)."""
    span = dt.timedelta(hours=hours) / slots
    start = now - dt.timedelta(hours=hours)
    out: list[bool | None] = [None] * slots
    for e in entries:
        try:
            t = dt.datetime.fromisoformat(e["t"])
        except (KeyError, TypeError, ValueError):
            continue
        if not start <= t <= now:
            continue
        i = min(slots - 1, (t - start) // span)
        if macs.intersection(e.get("on") or []):
            out[i] = True
        elif not e.get("partial") and out[i] is None:
            out[i] = False
    return out


def internet_counts(entries: list[dict], now: dt.datetime, days: int = 7) -> tuple[int, int, int]:
    """Δείγματα χωρίς καταγεγραμμένη αποτυχία, αποτυχίες, αβέβαια. Δεν μετράμε διάρκεια."""
    since = now - dt.timedelta(days=days)
    up = bad = unknown = 0
    for e in entries:
        try:
            if not since <= dt.datetime.fromisoformat(e["time"]) <= now:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        state = e.get("internet_state")
        if "internet_state" not in e and isinstance(e.get("bad"), list):
            # Παλιό αρχείο. Δεν κατέγραφε τους μη μετρήσιμους ελέγχους χωριστά.
            state = BAD if "Ίντερνετ" in e["bad"] else OK
        if state in (OK, WARN):
            up += 1
        elif state == BAD:
            bad += 1
        else:
            unknown += 1
    return up, bad, unknown


def uptime_pct(entries: list[dict], now: dt.datetime, days: int = 7) -> tuple[float | None, int]:
    """Ποσοστό δειγμάτων χωρίς καταγεγραμμένη αποτυχία και μέγεθος δείγματος."""
    up, bad, _ = internet_counts(entries, now, days)
    n = up + bad
    return (round(100 * up / n, 1) if n else None), n


def device_signal(v) -> dict | None:
    """Σήμα συσκευής από το router (wifi_connect_devices.signal). Μεγαλύτερο = καλύτερο. Τιμές 44-142 στο σπίτι.
    Σε μισά dB: dBm ≈ signal/2 − 100, άρα 142 ≈ −29 dBm, 56 ≈ −72 dBm. Ταίριαξε με μία μέτρηση (14/12): ο λέβητας
    είχε 58 στο router (≈ −71) και η εφαρμογή Smart Life έδειχνε −72 dBm.
    Όρια (14/12, μετά από παρατήρηση ότι συσκευές δίπλα στο router έβγαιναν «αδύναμες»):
    ≥80 (≈−60 dBm) 3 μπάρες · ≥56 (≈−72 dBm) 2 μπάρες · από κάτω 1 = αδύναμο.
    Προσοχή: συσκευές σε αναμονή (TV, Alexa, κινητό με κλειστή οθόνη) δείχνουν χαμηλότερα απ' όσο είναι."""
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    if v >= 80:
        return {"bars": 3, "state": OK, "value": v}
    if v >= 56:
        return {"bars": 2, "state": OK, "value": v}
    return {"bars": 1, "state": WARN, "value": v}


def uptime_seconds(status: dict | None) -> float | None:
    """Δευτερόλεπτα λειτουργίας από το status ενός router, ή None αν λείπει."""
    try:
        return float((status or {}).get("upTime"))
    except (TypeError, ValueError):
        return None


def reboot_text(up_s: float | None) -> str | None:
    """Έκανε επανεκκίνηση το τελευταίο 24ωρο; Βγαίνει μόνο από το uptime, οπότε δεν χάνεται αν η εφαρμογή
    ήταν κλειστή ή αν απέτυχε ένας ενδιάμεσος έλεγχος. Το χρώμα (πορτοκαλί την 1η ώρα) το βάζει το run."""
    if up_s is None or up_s >= 86400:
        return None
    if up_s < 3600:
        return f"έκανε επανεκκίνηση πριν από {int(up_s // 60)} λεπτά"
    h = int(up_s // 3600)
    return f"έκανε επανεκκίνηση πριν από {h} " + ("ώρα" if h == 1 else "ώρες")


def node_extra(status: dict | None) -> dict:
    """Από το status ενός κόμβου: μέρες λειτουργίας, RAM, και αν έκανε επανεκκίνηση την τελευταία ώρα."""
    s, out = status or {}, {}
    try:
        up = float(s.get("upTime"))
        out["uptime_days"] = round(up / 86400, 1)
        if up < 3600:
            out["rebooted_min"] = int(up // 60)
    except (TypeError, ValueError):
        pass
    m = pct((s.get("mem") or {}).get("usage"))
    if m is not None:
        out["mem"] = m
    return out


def probes_norm(mac) -> str:
    return str(mac or "").strip().upper().replace("-", ":")


def pct(v) -> int | None:
    """«0.12», «12%», 12 -> 12"""
    try:
        x = float(str(v).strip().rstrip("%"))
    except (TypeError, ValueError):
        return None
    return round(x * 100 if x <= 1 else x)


def mesh_from_topo(topo: dict | None) -> set[str]:
    """IP των κόμβων που το κύριο router βλέπει μέσα στο mesh (api/misystem/topo_graph)."""
    found: set[str] = set()

    def walk(n):
        if not isinstance(n, dict):
            return
        if n.get("ip"):
            found.add(str(n["ip"]))
        for leaf in n.get("leafs") or []:
            walk(leaf)
    walk((topo or {}).get("graph"))
    return found


# ---------- η μεγάλη φράση ----------
def verdict(nodes: list[dict], internet: tuple[str, str], ha: tuple[str, str], devices: dict | None,
            watch: list[dict] | None = None) -> tuple[str, str, str]:
    """(φράση, εξήγηση, χρώμα). watch: συσκευές υπό παρακολούθηση (π.χ. Mini PC): πορτοκαλί/κόκκινο ανεβαίνει εδώ."""
    office = nodes[0]
    if office["state"] == BAD:
        return "Το κύριο router δεν απαντά", f"{office['name']}: έλεγξε ρεύμα και καλώδια", BAD
    if internet[0] == BAD:
        if internet[1] == DNS_ERROR:
            return "Πρόβλημα DNS", "Οι εξωτερικές IP απαντούν. Απέτυχε η αναζήτηση ονόματος.", BAD
        if internet[1] == ROUTER_DNS_ERROR:
            return "Το DNS του router δεν απαντά", "Το ίντερνετ υπάρχει, αλλά μπορεί να μην ανοίγουν σελίδες", BAD
        return "Απέτυχε ο έλεγχος ίντερνετ", internet[1], BAD
    down = [n for n in nodes[1:] if n["state"] == BAD]
    if down:
        return f"{down[0]['name']}: δεν απαντά", "Όσα είναι μετά στην αλυσίδα εξαρτώνται από αυτό", BAD
    if internet[0] == GREY:
        return "Αβέβαιη σύνδεση στο ίντερνετ", internet[1], WARN
    def look(warns):                            # λέμε ΠΟΙΟ router είναι πορτοκαλί και γιατί
        more = f" (+{len(warns) - 1} ακόμα)" if len(warns) > 1 else ""
        return "Όλα δουλεύουν · ένα πράγμα θέλει ματιά", f"{warns[0]['name']}: {warns[0]['text']}{more}", WARN

    # πρώτα τα προβλήματα των router (απώλειες, mesh βαθμός 0): δεν τα σκεπάζει νέα συσκευή ή το Home Assistant
    warns = [n for n in nodes if n["state"] == WARN]
    real = [n for n in warns if not n.get("reboot")]
    if real:
        return look(real)
    for node in nodes:                          # μόνο πραγματικό πρόβλημα ζεύξης (βαθμός 0), όχι ο χοντρός βαθμός 1
        sig = node.get("sig") or {}
        if sig.get("state") == BAD:
            return "Πρόβλημα στη σύνδεση mesh", f"{node['name']} · {sig.get('label') or 'θέμα ζεύξης'}", WARN
    if ha[0] != OK:
        return "Έλεγξε το Home Assistant", ha[1] or "Η υπηρεσία δεν απαντά", WARN
    odd = [w for w in watch or [] if w.get("state") in (WARN, BAD)]     # π.χ. το Mini PC πήρε άλλη IP ή λείπει
    if odd:
        return f"Έλεγξε: {odd[0]['name']}", odd[0].get("text", ""), WARN
    new =[u for u in (devices or {}).get("unknown", []) if u.get("new")]
    if new:
        return "Νέα άγνωστη συσκευή", "Δες τη λίστα «Συσκευές» στο κέντρο", WARN
    if warns:                                   # πρόσφατη επανεκκίνηση: πληροφορία, όχι βλάβη, άρα μετά τα υπόλοιπα
        return look(warns)
    if internet[0] == WARN:
        return "Όλα δουλεύουν, με μια μικρή καθυστέρηση", "Ίντερνετ: " + internet[1], WARN
    if (devices or {}).get("source") == "pc":
        return "Μερικός έλεγχος συσκευών", "Εμφανίζονται μόνο όσες εντόπισε το PC.", WARN
    limited = [n["name"] for n in nodes if n.get("login") in ("error", "badpass", "cert", "partial")]
    no_mesh = [n["name"] for n in nodes if (n.get("sig") or {}).get("state") == GREY]
    notes = [f"{n['name']}: {n['reboot']}" for n in nodes if n.get("reboot")]
    if limited:
        notes.append("Ελλιπή στοιχεία από " + ", ".join(limited))
    if no_mesh:
        # το κύριο router δεν βάζει τον κόμβο στον χάρτη του mesh (π.χ. μετά από επανεκκίνηση): ο κόμβος δουλεύει, απλώς δεν ξέρουμε το σήμα
        notes.append(", ".join(no_mesh) + ": δουλεύει, αλλά το κύριο router δεν δίνει σήμα mesh")
    if notes:
        return "Το δίκτυο απαντά" if limited or no_mesh else "Όλα καλά στο σπίτι", " · ".join(notes), OK
    return "Όλα καλά στο σπίτι", f"{sum(1 for n in nodes if n['state'] == OK)} router, ίντερνετ και Home Assistant εντάξει", OK
