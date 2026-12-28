"""Τοπικά δείγματα 7 ημερών. Κάθε γραμμή περιέχει μόνο ώρα, MAC, κλειδιά και μετρήσεις."""
from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile


def _mac(value):
    return value.strip().upper().replace("-", ":") if isinstance(value, str) else ""


def _signal(value):
    try:
        value = int(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return value if value > 0 else None


def _snapshot(report):
    devices, nodes = {}, {}
    for group in ("known", "unknown", "private"):
        for item in (report.get("devices") or {}).get(group) or []:
            mac = _mac(item.get("mac"))
            if item.get("is_router") or not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac):
                continue
            via = item.get("via_key")
            devices[mac] = [via if isinstance(via, str) and via else None, _signal(item.get("signal"))]
    for node in report.get("nodes") or []:
        key = node.get("key")
        if isinstance(key, str) and key:
            signal = (node.get("sig") or {}).get("state")
            state = node.get("state")
            nodes[key] = [signal if signal in ("ok", "warn", "bad") else None,
                          state if state in ("ok", "warn", "bad", "grey") else None]
    return {"time": report["time"], "devices": devices, "nodes": nodes}


def tail(path: Path) -> list:
    """Αγνοεί μεμονωμένες κατεστραμμένες γραμμές."""
    try:
        lines = path.read_bytes().splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines:
        try:
            entry = json.loads(line)
            datetime.fromisoformat(entry["time"])
            if isinstance(entry.get("devices"), dict) and isinstance(entry.get("nodes"), dict):
                rows.append(entry)
        except (ValueError, KeyError, TypeError):
            continue
    return rows


def _window(entries, now, hours):
    start = now - timedelta(hours=hours)
    rows = []
    for entry in entries:
        try:
            t = datetime.fromisoformat(entry["time"])
            if start <= t <= now:
                rows.append((t, entry))
        except (ValueError, KeyError, TypeError):
            continue
    return [entry for _, entry in sorted(rows, key=lambda pair: pair[0])]


def append(path: Path, report: dict) -> None:
    """Αντικαθιστά το ίδιο δείγμα σε επανάληψη, διατηρεί τις τελευταίες 7 ημέρες."""
    now = datetime.fromisoformat(report["time"])
    rows = [r for r in _window(tail(path), now, 7 * 24) if r["time"] != report["time"]]
    rows.append(_snapshot(report))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False)
    try:
        with tmp:
            for row in rows:
                tmp.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        Path(tmp.name).replace(path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def signal_stats(entries, mac, now: datetime, hours=24) -> dict:
    """Οι αλλαγές αφορούν διαδοχικές γνωστές συνδέσεις. Η ώρα είναι του εντοπισμού."""
    mac, previous = _mac(mac), None
    samples, switches = [], []
    for entry in _window(entries, now, hours):
        pair = entry.get("devices", {}).get(mac)
        if not isinstance(pair, list) or len(pair) != 2:
            continue
        via, value = pair[0], _signal(pair[1])
        if value is not None:
            samples.append(value)
        if isinstance(via, str) and via:
            if previous and via != previous:
                switches.append((entry["time"], previous, via))
            previous = via
    return {"n": len(samples), "weak": sum(v < 56 for v in samples),
            "min": min(samples, default=None), "max": max(samples, default=None),
            "changes": len(switches), "switches": switches[::-1]}


def mesh_stats(entries, key, now: datetime, hours=24) -> dict:
    """Ξεχωρίζει την έλλειψη μέτρησης σε ενεργό κόμβο από την αποτυχία επικοινωνίας."""
    n = weak = missing = bad = 0
    for entry in _window(entries, now, hours):
        pair = entry.get("nodes", {}).get(key)
        if not isinstance(pair, list) or len(pair) != 2:
            continue
        signal, state = pair
        bad += state == "bad"
        if signal in ("ok", "warn", "bad"):
            n += 1
            weak += signal in ("warn", "bad")
        elif state in ("ok", "warn"):
            missing += 1
    return {"n": n, "weak": weak, "missing": missing, "bad": bad}
