"""Ειδοποίηση στο κινητό (εφαρμογή Home Assistant) όταν μπει άγνωστη συσκευή. Μία φορά για κάθε συσκευή.

Το κλειδί του Home Assistant (long-lived access token) το γράφει ΜΟΝΟ ο χρήστης στο παράθυρο «Ειδοποιήσεις στο κινητό».
Φυλάγεται με DPAPI στο secrets\\ha_token.bin, δεν τυπώνεται, δεν μπαίνει σε log.
Το HA απαντά μόνο σε HTTP (τοπικό δίκτυο). Γι' αυτό το κλειδί στέλνεται ΜΟΝΟ στην IP του known.json → home_assistant
και ΜΟΝΟ αν, σε αυτόν τον έλεγχο, η IP αυτή ανήκει στη MAC του known.json → home_assistant_mac (όχι σε κάποιον που την πήρε)."""
from __future__ import annotations

import datetime as dt
import json
import urllib.error
import urllib.request

from . import i18n

KEEP_DAYS = 30                       # πόσο θυμόμαστε ότι ειδοποιήσαμε για μια MAC
TITLE = "Δίκτυο: νέα συσκευή"


class NotifyError(Exception):
    pass


def _norm(mac: str | None) -> str:
    return (mac or "").upper().replace("-", ":")


def safe_host(report: dict, cfg: dict) -> str | None:
    """Η IP του HA, μόνο αν σε αυτόν τον έλεγχο τη φοράει η σωστή MAC. Αλλιώς None (δεν στέλνουμε κλειδί)."""
    ip, mac = cfg.get("home_assistant"), _norm(cfg.get("home_assistant_mac"))
    if not ip or not mac:
        return None
    for group in ("known", "unknown", "private"):
        for d in (report.get("devices") or {}).get(group, []):
            if d.get("ip") == ip:
                return ip if _norm(d.get("mac")) == mac else None
    return None


def pending(report: dict, sent: dict, now: dt.datetime) -> list[dict]:
    """Άγνωστες συσκευές (όχι κινητά με ιδιωτική MAC) για τις οποίες δεν έχουμε ήδη στείλει."""
    out = []
    for d in (report.get("devices") or {}).get("unknown", []):
        mac = _norm(d.get("mac"))
        if mac and mac not in sent:
            out.append(d)
    return out


def prune(sent: dict, now: dt.datetime) -> dict:
    keep = {}
    for mac, when in sent.items():
        try:
            if now - dt.datetime.fromisoformat(when) <= dt.timedelta(days=KEEP_DAYS):
                keep[mac] = when
        except (TypeError, ValueError):
            continue
    return keep


def message(devices: list[dict]) -> str:
    lines = []
    for d in devices[:5]:
        name = d.get("name") or i18n.tr("χωρίς όνομα")
        where = ", ".join(p for p in (d.get("via_name"), d.get("band"), d.get("ip")) if p)
        lines.append(f"{name} ({where})" if where else name)
    if len(devices) > 5:
        lines.append(f"και άλλες {len(devices) - 5}")
    return "Μπήκε στο δίκτυο: " + "; ".join(lines) + ". Αν είναι δική σου, δώσ' της όνομα στην εφαρμογή «Δίκτυο»."


def _call(host: str, token: str, method: str, path: str, body: dict | None = None, timeout: float = 6):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"http://{host}:8123{path}", data=data, method=method,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise NotifyError("το Home Assistant δεν δέχτηκε το κλειδί") from None
        raise NotifyError(f"το Home Assistant απάντησε σφάλμα {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError):
        raise NotifyError("το Home Assistant δεν απάντησε") from None


def phone_services(host: str, token: str) -> list[str]:
    """Τα κινητά με την εφαρμογή του HA: notify.mobile_app_*."""
    for dom in _call(host, token, "GET", "/api/services") or []:
        if dom.get("domain") == "notify":
            return sorted(s for s in (dom.get("services") or {}) if s.startswith("mobile_app_"))
    return []


def send(host: str, token: str, service: str, text: str, title: str = TITLE) -> None:
    if not service.startswith("mobile_app_"):
        raise NotifyError("άγνωστη υπηρεσία ειδοποίησης")
    _call(host, token, "POST", f"/api/services/notify/{service}", {"title": i18n.tr(title), "message": i18n.tr(text)})
