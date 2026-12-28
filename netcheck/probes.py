"""Έλεγχοι που δεν χρειάζονται κωδικό: ping (μέσω των Windows, χωρίς δικαιώματα διαχειριστή), πίνακας ARP,
DNS, Home Assistant, κάρτα δικτύου του PC. Όλα μόνο ανάγνωση. Καμία σάρωση θυρών."""
from __future__ import annotations

import ctypes
import re
import socket
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAC_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})")

_icmp = ctypes.WinDLL("iphlpapi.dll")
_icmp.IcmpCreateFile.restype = wintypes.HANDLE
_icmp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
_icmp.IcmpSendEcho.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, wintypes.WORD,
                               ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
_icmp.IcmpSendEcho.restype = wintypes.DWORD


def ping_once(ip: str, timeout_ms: int = 1000) -> float | None:
    """Ένα ping. Επιστρέφει χρόνο σε ms ή None αν δεν απάντησε."""
    try:
        addr = int.from_bytes(socket.inet_aton(ip), "little")
    except OSError:
        return None
    h = _icmp.IcmpCreateFile()
    if not h or h == wintypes.HANDLE(-1).value:
        return None
    try:
        data = b"diktyo-check"
        buf = ctypes.create_string_buffer(256)
        n = _icmp.IcmpSendEcho(h, addr, data, len(data), None, buf, len(buf), timeout_ms)
        if n == 0:
            return None
        status = int.from_bytes(buf.raw[4:8], "little")
        rtt = int.from_bytes(buf.raw[8:12], "little")
        return float(rtt) if status == 0 else None
    finally:
        _icmp.IcmpCloseHandle(h)


def ping(ip: str, count: int = 4, timeout_ms: int = 1000) -> dict:
    """«count» pings με μικρή παύση. {sent, got, avg, loss}"""
    times = []
    for i in range(count):
        r = ping_once(ip, timeout_ms)
        if r is not None:
            times.append(r)
        if i < count - 1:
            time.sleep(0.15)
    got = len(times)
    # jitter = μέση διαφορά διαδοχικών χρόνων (πόσο «τρεμοπαίζει» η σύνδεση)
    jitter = round(sum(abs(a - b) for a, b in zip(times, times[1:])) / (got - 1), 1) if got > 1 else None
    return {"ip": ip, "sent": count, "got": got, "avg": round(sum(times) / got, 1) if got else None,
            "loss": round(100 * (count - got) / count), "jitter": jitter}


def sweep(prefix: str = "192.168.31.", first: int = 5, last: int = 254, workers: int = 32, timeout_ms: int = 800) -> None:
    """Ήπιο ping σε όλο το δίκτυο, μόνο για να γεμίσει ο πίνακας ARP των Windows."""
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(lambda i: ping_once(f"{prefix}{i}", timeout_ms), range(first, last + 1)))


def arp_table(prefix: str = "192.168.31.") -> dict[str, str]:
    """{MAC: IP} από το `arp -a` (η έξοδος μπορεί να είναι στα ελληνικά: διαβάζουμε μόνο IP και MAC)."""
    out = subprocess.run(["arp", "-a"], capture_output=True, creationflags=NO_WINDOW, timeout=15).stdout
    text = out.decode("ascii", "replace")
    table: dict[str, str] = {}
    for ip, mac in MAC_RE.findall(text):
        mac = norm_mac(mac)
        if not ip.startswith(prefix) or ip.endswith(".255") or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if mac.startswith("01:00:5E"):          # multicast
            continue
        table[mac] = ip
    return table


def norm_mac(mac: str) -> str:
    return mac.strip().upper().replace("-", ":")


def is_private_mac(mac: str) -> bool:
    """«Ιδιωτική» (τυχαία) MAC κινητών: το 2ο ψηφίο είναι 2, 6, A ή E."""
    m = norm_mac(mac)
    return len(m) >= 2 and m[1] in "26AE"


def dns_router(ip: str) -> dict:
    """Το DNS του κύριου router, που χρησιμοποιούν οι συσκευές του σπιτιού. Τυχαίο όνομα κάτω από ΠΡΑΓΜΑΤΙΚΟ domain:
    δεν υπάρχει στη μνήμη του router, άρα πρέπει να ρωτήσει έξω (το *.invalid μπορεί να το απαντήσει μόνο του)."""
    r = dns((ip,), "example.com")
    return r if r["ok"] else dns((ip,), "cloudflare.com")        # δεύτερη ευκαιρία πριν πούμε «δεν απαντά»


def dns(servers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8"), domain: str = "invalid") -> dict:
    """Ρωτάει DNS server με ΤΥΧΑΙΟ όνομα — όχι τη μνήμη των Windows (που «απαντά» ακόμη και σε
    διακοπή). Έτσι φαίνεται η αληθινή διακοπή. Μετράει μόνο αν ο server όντως απαντήσει. {ok, ms}"""
    import os
    import struct
    parts = [os.urandom(6).hex(), *domain.split(".")]            # τυχαίο: καμία μνήμη δεν το έχει αποθηκευμένο
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"
    query = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0x0100, 1, 0, 0, 0) \
        + qname + struct.pack(">HH", 1, 1)
    best = None
    for srv in servers:
        t0 = time.perf_counter()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            try:
                s.sendto(query, (srv, 53))
                data = s.recv(512)
            finally:
                s.close()
        except OSError:
            continue
        # Έγκυρη απάντηση = ίδιο ID, flag «απάντηση», κωδικός 0 (NOERROR) ή 3 (NXDOMAIN)
        if len(data) >= 4 and data[:2] == query[:2] and (data[2] & 0x80) and (data[3] & 0x0F) in (0, 3):
            ms = (time.perf_counter() - t0) * 1000
            best = ms if best is None else min(best, ms)
    return {"ok": best is not None, "ms": round(best) if best is not None else None}


def home_assistant(ip: str, port: int = 8123) -> dict:
    """Απαντά η σελίδα του Home Assistant; (χωρίς κλειδί: μόνο το δημόσιο manifest.json)"""
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(f"http://{ip}:{port}/manifest.json", timeout=5) as r:
            ok = r.status == 200
    except Exception:
        ok = False
    return {"ok": ok, "ms": round((time.perf_counter() - t0) * 1000) if ok else None}


def pc_link() -> dict:
    """Η κάρτα δικτύου του PC: ταχύτητα σύνδεσης (π.χ. 1 Gbps)."""
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
           "Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1 -ExpandProperty LinkSpeed"]
    try:
        out = subprocess.run(cmd, capture_output=True, creationflags=NO_WINDOW, timeout=20).stdout
        speed = out.decode("ascii", "replace").strip()
    except Exception:
        speed = ""
    return {"ok": bool(speed), "speed": speed or None}
