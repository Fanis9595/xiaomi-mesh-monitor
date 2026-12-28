"""Αναζήτηση συσκευής στα τοπικά στοιχεία του τελευταίου ελέγχου. Καμία νέα κλήση στο δίκτυο."""
import tkinter as tk
from tkinter import ttk

from .details import dark_scrollbar

from .theme import INK, LAMP, PANEL, TRACK, BG
FIELD = BG


def _list(dash, win, rows):
    box = tk.Frame(win, bg=PANEL)
    box.pack(fill="both", expand=True, pady=dash.s(10))
    view = tk.Listbox(box, height=rows, width=82, font=dash.f(13), bg=FIELD, fg=INK,
                      selectbackground=TRACK, selectforeground=LAMP, activestyle="none",
                      exportselection=False, relief="flat", highlightthickness=0)
    dark_scrollbar(ttk.Style(win))
    bar = ttk.Scrollbar(box, orient="vertical", command=view.yview)
    view.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    view.pack(side="left", fill="both", expand=True)
    return view


def search(dash):
    devices = dash.report["devices"]
    win = dash.info_window("Αναζήτηση συσκευής", "Όνομα, IP, MAC, ζώνη Wi-Fi ή κόμβος · κλικ ή Enter για στοιχεία")
    query = tk.StringVar(win)
    entry = tk.Entry(win, textvariable=query, font=dash.f(15), bg=FIELD, fg=INK, insertbackground=LAMP,
                     highlightthickness=1, highlightbackground=LAMP, relief="flat")
    entry.pack(fill="x", ipady=dash.s(6))
    view = _list(dash, win, 14)
    status = tk.Label(win, bg=PANEL, fg=LAMP, font=dash.f(12, "bold"))
    status.pack(anchor="w")
    items = sorted([(kind, item) for kind in ("known", "unknown", "private", "offline")
                    for item in devices.get(kind, [])], key=lambda x: (x[0] == "offline", bool(x[1].get("is_router")), x[1]["name"].casefold()))
    found = []

    def refresh(*_):
        found.clear()
        view.delete(0, "end")
        words = query.get().casefold().split()
        for kind, item in items:
            parts = [item.get(k) or "" for k in ("name", "mac", "ip", "band", "via_name")]
            if not all(word in " ".join(parts).casefold() for word in words):
                continue
            found.append(item)
            label = parts[0] or parts[1]
            where = parts[4] or "άγνωστος κόμβος"
            if item.get("is_router"):
                where = "router"
            elif kind == "offline":
                where = "αβέβαιο" if devices.get("source") == "pc" else "εκτός"
            view.insert("end", "   " + "   ·   ".join(p for p in (label, where, parts[3], parts[2]) if p))
        status.configure(text=f"Αποτελέσματα   {len(found)} / {len(items)}")
        if found:
            view.selection_set(0)
            view.activate(0)

    def choose(_):
        indices = view.curselection()
        if indices:
            selected = found[indices[0]]
            win.after_idle(lambda: dash.device_popup(selected))
        return "break"

    query.trace_add("write", refresh)
    entry.bind("<Return>", choose)
    entry.bind("<Down>", lambda _: view.focus_set())
    view.bind("<Return>", choose)
    view.bind("<ButtonRelease-1>", choose)
    refresh()
    win.after_idle(entry.focus_set)
