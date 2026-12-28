"""Ένας πλήρης έλεγχος: μαζεύει τα αποτελέσματα, τα «μεταφράζει» και τα σώζει τοπικά."""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
from concurrent.futures import ThreadPoolExecutor

from . import logic, notify, probes, observations, secret
from .router import NODE_APIS, BadPassword, CertChanged, Router, RouterError

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "known.json"
DATA = ROOT / "data"
LAST = DATA / "last.json"
SEEN = DATA / "seen.json"
HISTORY = DATA / "history.jsonl"
PIN = DATA / "router_cert_sha256.txt"
SECRET = ROOT / "secrets" / "router.bin"
# Ένας κωδικός για όλα τα router (κοινός για κύριο και κόμβους). Κάθε router κρατάει το δικό του αποτύπωμα πιστοποιητικού.
PIN_NODE = lambda key: DATA / f"{key}_cert_sha256.txt"  # noqa: E731
OBSERVATIONS = DATA / "observations.jsonl"
HA_TOKEN = ROOT / "secrets" / "ha_token.bin"        # κλειδί Home Assistant για ειδοποιήσεις (το γράφει μόνο ο χρήστης)
NOTIFIED = DATA / "notified.json"                   # MAC → πότε στείλαμε ειδοποίηση (μία φορά ανά συσκευή)
HISTORY_DAYS = 7
SEEN_DAYS = 30          # πόσες μέρες κρατάμε μια MAC στο seen.json (οι ονομασμένες μένουν πάντα)


def notify_new(report: dict) -> str | None:
    """Μετά από έλεγχο: στέλνει στο κινητό τις νέες άγνωστες συσκευές. Επιστρέφει κείμενο μόνο αν κάτι δεν πήγε καλά."""
    if not HA_TOKEN.exists():
        return None
    cfg = read_config()
    service = cfg.get("ha_notify")
    if not service:
        return None
    now = dt.datetime.now()
    sent = notify.prune(load_json(NOTIFIED, {}), now)
    new = notify.pending(report, sent, now)
    if new:
        host = notify.safe_host(report, cfg)
        if not host:
            return "Ειδοποίηση: δεν βεβαιώθηκε ότι η διεύθυνση του Home Assistant είναι το δικό σου, δεν έστειλα"
        token = secret.load(HA_TOKEN)
        if not token:
            return "Ειδοποίηση: δεν διαβάστηκε το κλειδί του Home Assistant"
        try:
            notify.send(host, token, service, notify.message(new))
        except notify.NotifyError as e:
            return f"Ειδοποίηση: {e}"
        finally:
            token = None
        for d in new:
            sent[notify._norm(d.get("mac"))] = now.isoformat(timespec="seconds")
    save_json(NOTIFIED, sent)
    return None


def load_json(path: pathlib.Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path: pathlib.Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def append_history(entry: dict) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    start = dt.datetime.fromisoformat(entry["time"]) - dt.timedelta(days=HISTORY_DAYS)
    lines = []
    try:
        old = HISTORY.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        old = []
    for line in old:
        try:
            if dt.datetime.fromisoformat(json.loads(line)["time"]) >= start:
                lines.append(line)
        except (ValueError, KeyError, TypeError):
            continue
    lines.append(json.dumps(entry, ensure_ascii=False))
    tmp = HISTORY.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, HISTORY)


def read_config() -> dict:
    cfg = load_json(CONFIG, None)
    routers = cfg.get("routers") if isinstance(cfg, dict) else None
    if (not isinstance(routers, list) or not routers or
            not all(isinstance(r, dict) and r.get("key") and r.get("name") for r in routers)
            or not isinstance(cfg.get("devices", {}), dict)):
        raise ValueError("Το known.json δεν διαβάζεται ή λείπουν βασικά στοιχεία.")
    return cfg


def set_known_name(mac: str, name: str) -> None:
    """Όνομα συσκευής από το παράθυρο της εφαρμογής → config/known.json (μόνο στο PC)."""
    cfg = read_config()
    cfg.setdefault("devices", {})[probes.norm_mac(mac)] = name
    save_json(CONFIG, cfg)


PRESENCE = DATA / "presence.jsonl"     # ποιες συσκευές ήταν μέσα σε κάθε έλεγχο (μόνο MAC + ώρα, 7 μέρες)
PRESENCE_DAYS = 7


def append_presence(time_iso: str, macs, partial: bool = False) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    keep_from = (dt.datetime.fromisoformat(time_iso) - dt.timedelta(days=PRESENCE_DAYS)).isoformat(timespec="seconds")
    lines = []
    try:
        lines = [ln for ln in PRESENCE.read_text(encoding="utf-8").splitlines() if ln[7:26] >= keep_from]   # {"t": "…"
    except OSError:
        pass
    lines.append(json.dumps({"t": time_iso, "on": sorted(macs), "partial": partial}))
    tmp = PRESENCE.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, PRESENCE)


def presence_tail() -> list[dict]:
    out = []
    try:
        for ln in PRESENCE.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
    except OSError:
        pass
    return out


SPEED = DATA / "speed.json"


def run_speedtest(step=lambda phase: None) -> dict:
    """Speedtest μόνο από το κουμπί. Σώζει τις 20 τελευταίες μετρήσεις και βαθμολογεί με βάση τη γραμμή (340/175)."""
    from . import speed
    line = load_json(CONFIG, {}).get("line", {})
    r = speed.speedtest(step)
    r["time"] = dt.datetime.now().isoformat(timespec="seconds")
    r["state"] = logic.speed_state(r, line.get("down_mbps"), line.get("up_mbps"))
    hist = load_json(SPEED, [])
    hist = (hist if isinstance(hist, list) else [])[-19:] + [r]
    save_json(SPEED, hist)
    return r


def last_speed() -> dict | None:
    hist = load_json(SPEED, [])
    return hist[-1] if isinstance(hist, list) and hist else None


def history_tail(n: int | None = 48) -> list[dict]:
    """Οι τελευταίοι n έλεγχοι από το ιστορικό (για το ποσοστό σταθερότητας 7 ημερών)."""
    try:
        lines = HISTORY.read_text(encoding="utf-8").splitlines()
        if n is not None:
            lines = lines[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            entry = json.loads(line)
            if isinstance(entry, dict) and entry.get("time"):
                out.append(entry)
        except json.JSONDecodeError:
            pass
    return out


def speed_history() -> list[dict]:
    hist = load_json(SPEED, [])
    return [h for h in hist if isinstance(h, dict)] if isinstance(hist, list) else []


def read_node(key: str, ip: str | None, password: str | None, legacy: bool = False) -> tuple[str, dict | None]:
    """Κόμβος (κόμβος mesh): σύνδεση με τον κοινό κωδικό, μόνο ανάγνωση, αποσύνδεση.
    Ό,τι στραβό → απλώς το προσπερνάμε. Ποτέ δεν σβήνει τον κωδικό (αυτό το αποφασίζει μόνο το Office)."""
    if not password:
        return "nokey", None
    if not ip:
        return "noip", None
    try:
        return "ok", Router(PIN_NODE(key), host=ip, timeout=6, legacy_tls=legacy, apis=NODE_APIS).read_all(password)
    except BadPassword:
        return "badpass", None
    except CertChanged:
        return "cert", None
    except Exception:
        return "error", None


def check(password: str | None, step=lambda key, state, text="": None) -> dict:
    """step(key, "run"|"ok"|"warn"|"bad", κείμενο) ενημερώνει το παράθυρο σε κάθε βήμα."""
    cfg = read_config()
    routers = cfg.get("routers", [])
    now = dt.datetime.now()
    main_ip = routers[0].get("ip") or "192.168.31.1"          # προεπιλογή της Xiaomi
    prefix = main_ip.rsplit(".", 1)[0] + "."                    # π.χ. 192.168.31.

    # 1) router, ίντερνετ, DNS, Home Assistant, σάρωση: όλα μαζί
    for k in ("routers", "internet", "ha", "devices"):
        step(k, "run")
    with ThreadPoolExecutor(max_workers=8) as ex:
        f_nodes = {r["key"]: ex.submit(probes.ping, r["ip"]) for r in routers if r.get("ip")}
        f_net = [ex.submit(probes.ping, ip, 10) for ip in ("1.1.1.1", "8.8.8.8")]   # 10 για να φανεί και το jitter
        f_dns = ex.submit(probes.dns)
        f_rdns = ex.submit(probes.dns_router, routers[0]["ip"]) if routers[0].get("ip") else None
        ha_ip = cfg.get("home_assistant")      # χωρίς προεπιλογή: αν λείπει από το known.json, το Home Assistant βγαίνει γκρι
        f_ha = ex.submit(probes.home_assistant, ha_ip) if ha_ip else None
        f_link = ex.submit(probes.pc_link)
        f_sweep = ex.submit(probes.sweep, prefix)
        f_sweep.result()
        arp = probes.arp_table(prefix)
        pings = {k: f.result() for k, f in f_nodes.items()}
        net = [f.result() for f in f_net]
        dns, link = f_dns.result(), f_link.result()
        ha_raw = f_ha.result() if f_ha else {"ok": False, "ms": None, "unset": True}
        rdns = f_rdns.result() if f_rdns else None

    # Home Assistant: π.χ. σε VM σε ένα Mini PC. Μία δεύτερη ευκαιρία πριν πούμε «δεν απαντά»
    if ha_ip and not ha_raw["ok"]:
        ha_ping = probes.ping(ha_ip)
        ha_raw = probes.home_assistant(ha_ip) if ha_ping["got"] else ha_raw
        ha_raw["ping"] = ha_ping

    # 2) στοιχεία από το ίδιο το router, αν υπάρχει αποθηκευμένος κωδικός
    router_raw, router_status = None, "nokey"
    if password:
        step("router", "run")
        try:
            router_raw = Router(PIN, host=main_ip).read_all(password)
            router_status = "ok"
        except BadPassword:
            router_status = "badpass"
        except CertChanged:
            router_status = "cert"
        except Exception:                                   # ό,τι κι αν γίνει με το router, οι άλλοι έλεγχοι μένουν
            router_status = "error"

    # 3) «μετάφραση»
    rdev = logic.router_devices((router_raw or {}).get("devices"))
    mesh = logic.mesh_from_topo((router_raw or {}).get("topo"))

    # router που η IP του αλλάζει (επαναλήπτης): το βρίσκουμε από τη MAC, στο ARP ή στη λίστα του router
    for r in routers:
        if not r.get("ip"):
            ip = next((rdev[m]["ip"] for m in r.get("macs", []) if m in rdev and rdev[m].get("ip")), None) or \
                next((arp[m] for m in r.get("macs", []) if m in arp), None)   # πρώτα η πιστοποιημένη λίστα του router, μετά το ARP
            if ip:
                r["ip"] = ip
                pings[r["key"]] = probes.ping(ip)
    # οι υπόλοιποι κόμβοι, παράλληλα, μόνο αν το Office δέχτηκε τον κωδικό και ο κόμβος απαντά
    node_pw = password if router_status == "ok" else None
    with ThreadPoolExecutor(max_workers=3) as ex:
        fut = {r["key"]: ex.submit(read_node, r["key"], r.get("ip") if (pings.get(r["key"]) or {}).get("got") else None, node_pw,
                                   bool(r.get("legacy_tls")))
               for r in routers[1:]}
        node_reads = {k: f.result() for k, f in fut.items()}
    # χάθηκε κάποιο ping; ξαναμέτρα με 10 πριν βγει πορτοκαλί (ένα τυχαίο χαμένο δεν είναι πρόβλημα)
    for r in routers:
        p = pings.get(r["key"])
        if p and 0 < p["got"] < p["sent"]:
            pings[r["key"]] = probes.ping(r["ip"], 10)
    nodes = []
    links = logic.mesh_parents((router_raw or {}).get("topo"), routers)
    for r in routers:
        in_arp = any(m in arp for m in r.get("macs", []))
        in_router = (any(m in rdev for m in r.get("macs", [])) or (r.get("ip") in mesh)) if router_raw else None
        st, txt = logic.node_state(pings.get(r["key"]), in_arp, in_router)
        nodes.append({"key": r["key"], "name": r["name"], "role": r.get("role", ""), "ip": r.get("ip"), "state": st, "text": txt,
                      "parent": links.get(r["key"]) or r.get("parent"), "parent_measured": r["key"] in links,
                      "ping": pings.get(r["key"])})
    nodes = logic.chain(nodes)
    internet = logic.internet_state(net, dns, nodes[0]["state"] != logic.BAD, rdns)
    if ha_raw.get("unset"):
        ha = (logic.GREY, "δεν έχει οριστεί διεύθυνση (known.json → home_assistant)")
    elif ha_raw["ok"]:
        ha = (logic.OK, f"απαντά · {logic.fmt_ms(ha_raw['ms'])}")
    elif ha_raw.get("ping", {}).get("got"):
        ha = (logic.WARN, "το μηχάνημα απαντά, το Home Assistant όχι")
    else:
        ha = (logic.BAD, "δεν απαντά")

    present = {m: {"ip": ip} for m, ip in arp.items()}
    for m, info in rdev.items():                       # το router ξέρει και όσους «κοιμούνται» και το δίκτυο επισκεπτών
        present[m] = {**present.get(m, {}), **info, "ip": info.get("ip") or present.get(m, {}).get("ip")}
    # σήμα κάθε συσκευής Wi-Fi: από το Office και από κάθε κόμβο για τις δικές του
    radios = {routers[0]["key"]: logic.wifi_signals((router_raw or {}).get("wcd"))}
    radios.update({key: logic.wifi_signals((raw or {}).get("wcd")) for key, (_st, raw) in node_reads.items()})
    for m, tot in logic.device_totals((router_raw or {}).get("stat")).items():   # πόσα GB έφαγε η καθεμία
        if m in present:
            present[m].update(tot)
    for m, key in cfg.get("wired", {}).items():                          # καλώδιο σε κόμβο mesh (π.χ. PC με καλώδιο σε κόμβο)
        m = probes.norm_mac(m)
        r_w = next((r for r in routers if r["key"] == key), None)
        if m in present and r_w and r_w.get("macs"):
            present[m].update(band="καλώδιο", via=probes.norm_mac(r_w["macs"][0]))
    seen = load_json(SEEN, {})
    rnames = logic.router_names((router_raw or {}).get("devall"))       # ονόματα που έδωσε ο χρήστης στο router (και παλιών)
    for m, nm in rnames.items():
        if m in seen and seen[m].get("name") != nm:
            seen[m]["name"] = nm
    hidden = {probes.norm_mac(m) for m in cfg.get("forget", [])}       # αποσυρμένα (π.χ. το 4A): ούτε στη λίστα συσκευών
    devices = logic.classify_devices({m: v for m, v in present.items() if m not in hidden}, cfg.get("devices", {}), seen, now)
    present_macs = set(present)
    router_macs = {probes.norm_mac(m) for r in routers for m in r.get("macs", [])}
    wired = {probes.norm_mac(m): key for m, key in cfg.get("wired", {}).items()}
    router_keys = {probes.norm_mac(m): r["key"] for r in routers for m in r.get("macs", [])}
    items = [item for group in ("known", "unknown", "private") for item in devices[group]]
    for item in items:
        m = item["mac"]
        item["is_router"] = m in router_macs
        logic.assign_link(item, routers, radios, m in rdev, wired.get(m))
        if m in router_keys:
            item.update(router_key=router_keys[m], via_key=None, via_name="router", via_source="")
    devices["offline"] = sorted(({"mac": m, "name": n} for m, n in cfg.get("devices", {}).items()
                                 if not m.startswith("_") and probes.norm_mac(m) not in present_macs
                                 and probes.norm_mac(m) not in hidden and probes.norm_mac(m) not in router_macs), key=lambda i: i["name"].lower())
    # συσκευές «υπό παρακολούθηση» (config → watch), π.χ. ένα PC που θέλεις να ξέρεις αν είναι μέσα
    watch = []
    for w in cfg.get("watch", []):
        m = probes.norm_mac(w.get("mac", ""))
        ip = (present.get(m) or {}).get("ip")
        watch.append(logic.watch_state(w.get("name", m), m, present, probes.ping(ip, 3) if ip and not w.get("no_ping") else None,
                                       routers, w.get("ip"), bool(w.get("always_on"))))
        if not rdev and m not in present:                                # χωρίς τη λίστα του router δεν είμαστε σίγουροι
            watch[-1].update(state=logic.GREY, text="δεν εντοπίστηκε στον μερικό έλεγχο")
        if not rdev and watch[-1]["state"] == logic.WARN:                # «άλλη IP» μόνο από το ARP μπορεί να είναι παλιά εγγραφή
            watch[-1].update(state=logic.GREY, text=f"στο {watch[-1].get('ip')} κατά το PC (μερικός έλεγχος, όχι σίγουρο)")
    # Home Assistant (VM στο Mini PC): αν δεν απαντά, πες και το γιατί, αν φαίνεται
    ha_mac = probes.norm_mac(cfg.get("home_assistant_mac", ""))
    host_mac = probes.norm_mac(cfg.get("home_assistant_host", ""))     # το μηχάνημα που το τρέχει (Mini PC)
    if ha_mac and ha_ip:
        vm_ip = (present.get(ha_mac) or {}).get("ip")
        if vm_ip and vm_ip != ha_ip and rdev and ha[0] != logic.OK:      # αν απαντά στη σωστή IP, δεν μας νοιάζει τι λέει το ARP
            ha = (ha[0], f"πήρε άλλη IP ({vm_ip} αντί για {ha_ip}): έλεγξε τη σταθερή διεύθυνση")
        elif ha[0] == logic.BAD:
            host = next((wv for wv in watch if wv.get("mac") == host_mac), None) if host_mac else None
            if host and host["state"] == logic.BAD:
                ha = (logic.BAD, "δεν απαντά · το Mini PC δεν φαίνεται (κλειστό;)")
            elif not vm_ip and rdev:
                ha = (logic.BAD, "δεν απαντά · δεν φαίνεται η εικονική μηχανή (VirtualBox;)")
    seen_now = devices.pop("seen")
    keep_names = {probes.norm_mac(m) for m in cfg.get("devices", {}) if not m.startswith("_")}
    cutoff = (now - dt.timedelta(days=SEEN_DAYS)).isoformat(timespec="seconds")
    seen_now = {m: rec for m, rec in seen_now.items()                 # κόψε παλιές MAC (π.χ. ιδιωτικές που ήρθαν μία φορά)
                if m in keep_names or (rec.get("last") or rec.get("first") or "") >= cutoff}
    save_json(SEEN, seen_now)
    # άτομα (π.χ. Nikos): όλες οι συσκευές τους, ακόμα κι αν άλλαξαν MAC, από γνωστές + router + όσα έχουμε δει
    people = cfg.get("people", [])
    forget = {probes.norm_mac(m) for m in cfg.get("forget", [])}       # παλιές MAC που ο χρήστης δεν θέλει στο ιστορικό
    allnames = {**{m: (v.get("name") or "") for m, v in seen_now.items()}, **rnames,
                **{probes.norm_mac(m): n for m, n in cfg.get("devices", {}).items() if not m.startswith("_")}}
    devices["people"] = {p: sorted(({"mac": m, "name": n, "on": m in present_macs} for m, n in allnames.items()
                                    if m not in forget and logic.person_of(n, [p])), key=lambda d: (not d["on"], d["name"].lower()))
                         for p in people}
    devices["source"] = "router" if rdev else "pc"
    devices["count"] = len(items)
    devices["router_count"] = sum(it["is_router"] for it in items)

    # σήμα κάθε κόμβου: από τον χάρτη mesh (topo_graph) του Office
    topo = (router_raw or {}).get("topo")
    sigs = logic.mesh_signals(topo)
    office_key = routers[0]["key"]
    no_topo = {office_key} | {r["key"] for r in routers if r.get("mesh_signal") is False}   # π.χ. παλιό AX1800: λείπει πάντα από το γράφημα
    for n in nodes:
        if n.get("ip") in sigs:
            n["sig"] = sigs[n["ip"]]
        elif topo and n["key"] not in no_topo and n["state"] in (logic.OK, logic.WARN):   # ήρθε χάρτης, αλλά λείπει ο κόμβος
            n["sig"] = dict(logic.NO_MESH)
    # στοιχεία από κάθε κόμβο: uptime/RAM, και αν έκανε επανεκκίνηση το τελευταίο 24ωρο (πορτοκαλί μόνο την 1η ώρα)
    for n in nodes:
        st_k, raw_k = node_reads.get(n["key"], (None, None))
        status_k = (router_raw or {}).get("status") if n["key"] == office_key else (raw_k or {}).get("status")
        extra = logic.node_extra(status_k) if (n["key"] == office_key or st_k == "ok") else {}
        if n["key"] == office_key:
            st_k, raw_k = router_status, router_raw                       # αποτυχία στο κύριο router να φαίνεται κι αυτή
        n["login"] = "partial" if st_k == "ok" and not (raw_k or {}).get("status") else st_k
        n.update(extra)
        up_s = logic.uptime_seconds(status_k)
        note = logic.reboot_text(up_s)
        if note and n["state"] == logic.OK:
            n["reboot"] = note
            if up_s < 3600:
                n["state"], n["text"] = logic.WARN, note
            else:
                n["text"] += " · " + note.replace("έκανε επανεκκίνηση πριν από", "επανεκκίνηση πριν")

    best_net = max(net, key=lambda p: (p["got"], -(p.get("avg") or 0)))
    big, sub, color = logic.verdict(nodes, internet, ha, devices, watch)
    report = {
        "time": now.isoformat(timespec="seconds"),
        "verdict": {"text": big, "sub": sub, "state": color},
        "nodes": nodes,
        "internet": {"state": internet[0], "text": internet[1], "ms": best_net.get("avg"),
                     "dns_ms": (rdns or dns).get("ms"), **{k: best_net.get(k) for k in ("jitter", "loss")}},
        "watch": watch,
        "ha": {"state": ha[0], "text": ha[1]},
        "pc_link": link,
        "devices": devices,
        "router": {"status": router_status, **logic.router_summary(router_raw)},
    }
    worst = lambda states: next((s for s in (logic.BAD, logic.WARN) if s in states), logic.OK)  # noqa: E731
    step("routers", worst([n["state"] for n in nodes] +
                          [(n.get("sig") or {}).get("state") for n in nodes
                           if (n.get("sig") or {}).get("state") in (logic.WARN, logic.BAD)]))
    step("internet", internet[0])
    step("ha", ha[0])
    step("devices", logic.WARN if not rdev or any(u.get("new") for u in devices["unknown"]) else logic.OK)
    if password:
        step("router", logic.OK if router_status == "ok" else logic.BAD,
             {"badpass": "λάθος κωδικός", "cert": "άλλαξε πιστοποιητικό", "error": "δεν απάντησε"}.get(router_status, ""))
    save_json(LAST, report)
    bad = [n["name"] for n in nodes if n["state"] == logic.BAD]
    if internet[0] == logic.BAD:
        bad.append("Ίντερνετ")
    if ha[0] == logic.BAD:
        bad.append("Home Assistant")
    bad += [w["name"] for w in watch if w["state"] == logic.BAD]           # π.χ. Mini PC που λείπει
    append_history({"time": report["time"], "bad": bad, "internet_state": internet[0],
                    "metrics": {k: report["internet"].get(k) for k in ("ms", "dns_ms", "loss", "jitter")},
                    "verdict_state": color, "summary": big, "detail": sub,
                    "unknown_new": sum(1 for u in devices["unknown"] if u.get("new"))})
    append_presence(report["time"], present_macs - hidden, partial=not rdev)
    try:
        observations.append(OBSERVATIONS, report)
    except (OSError, ValueError):
        report["observation_error"] = True
    return report
