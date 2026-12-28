"""Speedtest μόνο με το κουμπί (ποτέ αυτόματα: φορτώνει τη γραμμή για ~20 δευτερόλεπτα).
Μετράει από αυτό το PC (με καλώδιο) προς τους δημόσιους server του Cloudflare (speed.cloudflare.com):
δεν στέλνει κανένα προσωπικό στοιχείο, μόνο τυχαία bytes.
Το Cloudflare βάζει όριο: αν πατηθεί πολλές φορές στη σειρά, απαντά «429» και πρέπει να περιμένεις λίγα λεπτά."""
from __future__ import annotations

import http.client
import os
import ssl
import threading
import time

from .probes import ping

HOST = "speed.cloudflare.com"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Diktyo-speedtest"}


class Limited(Exception):
    """Το Cloudflare ζήτησε να περιμένουμε (429)."""


def _conn(timeout: float) -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(HOST, context=ssl.create_default_context(), timeout=timeout)


def _measure(worker, seconds: float, streams: int) -> tuple[int, bool]:
    """Παράλληλες ροές για «seconds». Μετράμε bytes μετά το πρώτο δευτερόλεπτο («ζέσταμα») / πραγματικό χρόνο."""
    lock = threading.Lock()
    start = time.perf_counter()
    warm, stop = start + 1.0, start + seconds
    counted = [0]
    limited = [False]

    def add(n: int) -> None:
        if time.perf_counter() >= warm:
            with lock:
                counted[0] += n

    def guarded():
        try:
            worker(add, stop)
        except Limited:
            limited[0] = True

    threads = [threading.Thread(target=guarded, daemon=True) for _ in range(streams)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(seconds + 8)
    elapsed = max(min(time.perf_counter(), stop) - warm, 0.5)
    return round(counted[0] * 8 / elapsed / 1_000_000), limited[0]


def _down_worker(add, stop) -> None:
    c = _conn(8)
    try:
        while time.perf_counter() < stop:
            try:
                c.request("GET", "/__down?bytes=25000000", headers=UA)
                r = c.getresponse()
                if r.status == 429:
                    raise Limited
                if r.status != 200:                     # σφάλμα: μην μετρήσεις το σώμα του λάθους σαν κατέβασμα
                    r.read(); c.close(); c = _conn(8); time.sleep(0.2); continue
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    add(len(chunk))
                    if time.perf_counter() >= stop:
                        return
            except (OSError, http.client.HTTPException):
                c.close(); c = _conn(8); time.sleep(0.2)
    finally:
        c.close()


def _up_worker(add, stop) -> None:
    """Κομμάτια 4 MB. Ένα «παγωμένο» αίτημα κόβεται στα 3 δευτερόλεπτα για να μη χαλάει τη μέτρηση."""
    blob = os.urandom(4_000_000)
    c = _conn(3)
    try:
        while time.perf_counter() < stop:
            try:
                c.request("POST", "/__up", body=blob, headers={**UA, "Content-Type": "application/octet-stream"})
                r = c.getresponse()
                r.read()
                if r.status == 429:
                    raise Limited
                if r.status == 200:
                    add(len(blob))                      # μόνο επιτυχία μετράει· σφάλμα (403/5xx) ΔΕΝ είναι ανέβασμα
                else:
                    c.close(); c = _conn(3); time.sleep(0.2)
            except (OSError, http.client.HTTPException):
                c.close(); c = _conn(3); time.sleep(0.2)
    finally:
        c.close()


def speedtest(step=lambda phase: None, down_s: float = 9, up_s: float = 9) -> dict:
    """{ok, ping, down, up, reason} σε ms / Mbps. step("ping"|"down"|"up") για το παράθυρο."""
    step("ping")
    p = ping("1.1.1.1", count=5)["avg"]
    if p is None:
        return {"ok": False, "ping": None, "down": None, "up": None, "reason": "χωρίς ίντερνετ"}
    step("down")
    down, lim1 = _measure(_down_worker, down_s, 6)
    step("up")
    up, lim2 = _measure(_up_worker, up_s, 4)
    if lim1 or lim2:
        return {"ok": False, "ping": p, "down": down or None, "up": up or None,
                "reason": "το Cloudflare ζήτησε να περιμένουμε λίγα λεπτά"}
    return {"ok": down > 0 and up > 0, "ping": p, "down": down, "up": up, "reason": "" if down and up else "δεν ολοκληρώθηκε"}
