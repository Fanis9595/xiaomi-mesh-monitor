"""Καρτέλα κόμβου. Δείχνει το τελευταίο στιγμιότυπο, χωρίς νέο έλεγχο."""
from datetime import datetime
import tkinter as tk
from tkinter import ttk

from . import logic, observations


from .theme import INK as _INK, MUTED as _MUTED, LAMP as _LAMP, LINE as _LINE, WARN as _WARN   # κοινά χρώματα (theme.py)
from .theme import PANEL as _PANEL, ROW_ALT as _ALT, TRACK as _SOFT
_LOGIN = {
    "ok": "Επιτυχής ανάγνωση",
    "partial": "Μερική ανάγνωση · λείπουν ορισμένα στοιχεία",
    "error": "Αποτυχία ανάγνωσης στοιχείων",
    "cert": "Άλλαξε το πιστοποιητικό · διακόπηκε η ανάγνωση",
    "badpass": "Το router δεν δέχτηκε τον κωδικό",
    "nokey": "Δεν χρησιμοποιήθηκε κωδικός",
    "noip": "Δεν έγινε ανάγνωση · χωρίς διεύθυνση ή απόκριση",
}


def dark_scrollbar(style):
    """Το θέμα των Windows αφήνει λευκές μπάρες κύλισης και επικεφαλίδες· το clam δέχεται χρώματα."""
    style.theme_use("clam")
    style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
        ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
    style.configure("Vertical.TScrollbar", background=_LINE, troughcolor=_PANEL, bordercolor=_PANEL,
                    lightcolor=_LINE, darkcolor=_LINE, gripcount=0, width=10)
    style.map("Vertical.TScrollbar", background=[("active", _MUTED), ("disabled", _PANEL)])


def _ping_text(node):
    p = node.get("ping")
    if not p:
        # Τα παλιά στιγμιότυπα κρατούσαν μόνο τη συνοπτική ένδειξη.
        if "ping" not in node and "rebooted_min" not in node:
            return node.get("text") or "Χωρίς μέτρηση"
        return "Χωρίς μέτρηση"
    replies = f"{p['got']}/{p['sent']} απαντήσεις"
    if not p["got"]:
        return replies
    return f"{replies} · μέσος χρόνος {logic.fmt_ms(p.get('avg'))}"


def _node_rows(node, report, stats):
    nodes = report["nodes"]
    idx = next(i for i, n in enumerate(nodes) if n["key"] == node["key"])
    main = not idx
    router = report.get("router") or {}
    login = (router.get("status") if main else None) or node.get("login")
    rows = [("PING", _ping_text(node)), ("ΣΤΟΙΧΕΙΑ ROUTER", _LOGIN.get(login, "Δεν έγινε ανάγνωση"))]
    if node.get("state") == logic.GREY and node.get("text"):
        rows.append(("ΚΑΤΑΣΤΑΣΗ", node["text"]))
    if not main:
        parent = next((n for n in nodes if n["key"] == node.get("parent")), None)
        route = (f"{parent['name']} · από τις ρυθμίσεις του χάρτη" if parent else
                 f"{nodes[idx - 1]['name']} · εκτίμηση από τη σειρά στον χάρτη")
        if parent and node.get("parent_measured"):
            route = f"{parent['name']} · από τον τελευταίο έλεγχο mesh"
        link = (node.get("sig") or {}).get("label") or "Χωρίς μέτρηση"
        rows.extend([("ΠΡΟΣ ΚΟΜΒΟ", route), ("ΣΥΝΔΕΣΗ MESH", link)])
    data = router if main else node
    usage = []
    if data.get("rebooted_min") is not None:
        usage.append(f"επανεκκίνηση πριν από {data['rebooted_min']} λεπτά")
    elif data.get("uptime_days") is not None:
        days = data["uptime_days"]
        if days == 1:
            usage.append("1 ημέρα")
        else:
            usage.append(f"{days:g} ημέρες".replace(".", ",") if days else "λιγότερο από μία ημέρα")
    if data.get("mem") is not None:
        usage.append(f"RAM {data['mem']}%")
    if usage:
        rows.append(("ΛΕΙΤΟΥΡΓΙΑ", " · ".join(usage)))

    n, weak, missing, bad = (stats[k] for k in ("n", "weak", "missing", "bad"))
    if not main:
        sample = f"Μετρήσεις {n} · αδύναμο ή προβληματικό σήμα {weak} · χωρίς ένδειξη {missing}"
        rows.append(("MESH · 24 ΩΡΕΣ", sample if n or missing else "Χωρίς μετρήσεις σήματος"))
    if bad or main:
        rows.append(("ΚΟΜΒΟΣ · 24 ΩΡΕΣ", f"Έλεγχοι με κόκκινη ένδειξη {bad}" if n or missing or bad else
                     "Χωρίς καταγραφές"))
    return rows


def _clients(devices, key):
    pairs = []
    for kind in ("known", "unknown", "private"):
        for item in devices.get(kind, []):
            if item.get("is_router") or item.get("via_key") != key:
                continue
            sig = None if item.get("band") == "καλώδιο" else logic.device_signal(item.get("signal"))
            pairs.append((item, sig))
    return sorted(pairs, key=lambda pair: (pair[1]["value"] if pair[1] else float("inf"),
                                           (pair[0].get("name") or "").casefold()))


def _device_list(dash, win, pairs):
    s = dash.s
    panel = tk.Frame(win, bg=_PANEL)
    panel.pack(fill="x", pady=(s(14), s(8)))
    tk.Label(panel, text=f"Συσκευές εδώ: {len(pairs)}", bg=_PANEL, fg=_LAMP,
             font=dash.f(12, "bold")).pack(side="left")
    if not pairs:
        tk.Label(win, text="Δεν εντοπίστηκαν συσκευές που να αντιστοιχούν σε αυτόν τον κόμβο.",
                 bg=_ALT, fg=_MUTED, font=dash.f(13), padx=s(14), pady=s(17)).pack(fill="x")
        return
    tk.Label(panel, text="Κλικ σε συσκευή για λεπτομέρειες", bg=_PANEL, fg=_MUTED,
             font=dash.f(12)).pack(side="right")
    frame = tk.Frame(win, bg=_PANEL)
    frame.pack(fill="x")
    style = ttk.Style(win)
    dark_scrollbar(style)
    style.configure("Node.Treeview", bordercolor=_PANEL, lightcolor=_PANEL, darkcolor=_PANEL, background=_PANEL, fieldbackground=_PANEL,
                    foreground=_INK, font=dash.f(13), rowheight=s(30), borderwidth=0)
    style.map("Node.Treeview", foreground=[("selected", _INK)], background=[("selected", _SOFT)])
    style.configure("Node.Treeview.Heading", background=_PANEL, foreground=_MUTED, relief="flat", borderwidth=0, font=dash.f(12))
    style.map("Node.Treeview.Heading", background=[("active", _PANEL)])
    columns = (("name", "Συσκευή", 240), ("band", "Σύνδεση", 98), ("signal", "Σήμα", 124),
               ("down", "↓ Mbps", 78), ("up", "↑ Mbps", 78))
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="browse",
                        height=min(len(pairs), 9), style="Node.Treeview")
    for col, label, width in columns:
        anchor = "w" if col == "name" else "center"
        tree.heading(col, text=label, anchor=anchor)
        tree.column(col, anchor=anchor, width=s(width), stretch=False)
    tree.tag_configure("weak", foreground=_WARN, background="#3B3234")
    tree.tag_configure("alt", background=_ALT)
    for i, (device, sig) in enumerate(pairs):
        name = device.get("name") or device.get("ip") or "Άγνωστη συσκευή"
        name = dash.fit(name, 13, columns[0][2] - 14)
        weak = sig and sig["state"] == logic.WARN
        signal = str(sig["value"]) if sig else "—"
        if weak:
            signal += " · αδύναμο"
        band = {"2.4G": "2,4 GHz", "5G": "5 GHz"}.get(device.get("band"), device.get("band") or "—")
        traffic = [f"{device[k]:.2f}".replace(".", ",") if device.get(k) is not None else "—" for k in ("down", "up")]
        tree.insert("", "end", iid=str(i), values=(name, band, signal, *traffic),
                    tags=("weak",) if weak else ("alt",) if i % 2 else ())
    if len(pairs) > 9:
        bar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        bar.pack(side="right", fill="y")
        tree.configure(yscrollcommand=bar.set)
    tree.pack(side="left", fill="both", expand=True)

    def open_device(row):
        if row not in (None, ""):
            item = pairs[int(row)][0]
            win.after_idle(lambda: dash.device_popup(item))
        return "break"

    tree.bind("<ButtonRelease-1>", lambda e: open_device(tree.identify_row(e.y))
              if tree.identify_region(e.x, e.y) == "cell" else None)
    tree.bind("<Return>", lambda _: open_device(tree.focus()))
    tree.bind("<Motion>", lambda e: tree.configure(cursor="hand2" if tree.identify_row(e.y) else ""))
    tree.focus("0")
    tree.focus_set()
    tk.Label(win, text="Στην κλίμακα του router, μεγαλύτερη τιμή σημαίνει καλύτερο σήμα. Η παύλα σημαίνει «χωρίς μέτρηση».",
             bg=_PANEL, fg=_MUTED, font=dash.f(11), justify="left", wraplength=s(610)).pack(anchor="w", pady=(s(8), 0))


def show_node(dash, node):
    report = dash.report
    key = node["key"]
    timestamp = report.get("time")
    role = "Κύριο router" if report["nodes"][0]["key"] == key else "Κόμβος mesh"
    state = {logic.OK: "Απαντά", logic.WARN: "Θέλει προσοχή", logic.BAD: "Δεν απαντά",
             logic.GREY: "Αβέβαιη κατάσταση"}
    subtitle = [role, state.get(node.get("state"), "Χωρίς ένδειξη")]
    if node.get("ip"):
        subtitle.append(node["ip"])
    if timestamp:
        subtitle.append(f"Έλεγχος {datetime.fromisoformat(timestamp):%d/%m  %H:%M}")
    win = dash.info_window(node["name"], "   ·   ".join(subtitle))
    stats = observations.mesh_stats(dash.observations, key, datetime.now(), hours=24)
    dash.kv(win, _node_rows(node, report, stats))
    _device_list(dash, win, _clients(report.get("devices") or {}, key))
