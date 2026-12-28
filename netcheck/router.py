"""Ανάγνωση στοιχείων από το κύριο router Xiaomi (AX3000T, 192.168.31.1) με τον κωδικό διαχειριστή.
ΜΟΝΟ ανάγνωση: καλούμε μόνο σελίδες κατάστασης, ποτέ ρυθμίσεις, επανεκκίνηση ή αλλαγές.

Σύνδεση όπως η ίδια η σελίδα του router: nonce = 0_<MAC PC>_<ώρα>_<τυχαίο>,
κωδικός = SHA256(nonce + SHA256(κωδικός + key)) (ή SHA1 σε παλιό υλικολογισμικό). Ο καθαρός κωδικός δεν ταξιδεύει ποτέ.
Το router έχει αυτο-υπογεγραμμένο πιστοποιητικό: την πρώτη φορά κρατάμε το «αποτύπωμά» του
και αν αλλάξει ποτέ, σταματάμε χωρίς να στείλουμε τίποτα (προστασία από κάποιον που παριστάνει το router)."""
from __future__ import annotations

import hashlib
import http.client
import json
import pathlib
import random
import re
import ssl
import time
import urllib.parse

HOST = "192.168.31.1"
READ_ONLY_APIS = {
    "status": "api/misystem/status",
    "devices": "api/misystem/devicelist",
    "wan": "api/xqnetwork/wan_info",
    "topo": "api/misystem/topo_graph",
    "wcd": "api/xqnetwork/wifi_connect_devices",   # σήμα ανά συσκευή Wi-Fi (σχετική κλίμακα, βλ. logic.device_signal)
    "stat": "api/xqnetwork/devices_statistics",    # σύνολο ↓/↑ bytes ανά συσκευή (ό,τι θυμάται το router)
    "devall": "api/misystem/devicelist?online=0",  # και οι παλιές συσκευές, με τα ονόματα που τους έδωσε ο χρήστης
}


class RouterError(Exception):
    pass


class BadPassword(RouterError):
    pass


class CertChanged(RouterError):
    pass


def password_hash(password: str, key: str, nonce: str, sha256: bool) -> str:
    h = hashlib.sha256 if sha256 else hashlib.sha1
    return h((nonce + h((password + key).encode("utf-8")).hexdigest()).encode("utf-8")).hexdigest()


def make_nonce(device_id: str, now: float | None = None) -> str:
    return f"0_{device_id}_{int(now if now is not None else time.time())}_{random.randint(0, 9999)}"


def parse_login_page(html: str) -> tuple[str, str]:
    """(key, deviceId) από τη σελίδα σύνδεσης."""
    key = re.search(r"key:\s*'([0-9a-fA-F]{16,64})'", html)
    dev = re.search(r"var\s+deviceId\s*=\s*'([^']+)'", html)
    if not key or not dev:
        raise RouterError("δεν αναγνώρισα τη σελίδα σύνδεσης του router")
    return key.group(1), dev.group(1)


class Router:
    def __init__(self, pin_file: pathlib.Path, host: str = HOST, timeout: float = 8,
                 legacy_tls: bool = False, apis: dict | None = None):
        self.host, self.timeout, self.pin_file = host, timeout, pin_file
        self.apis = apis or READ_ONLY_APIS
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE          # αυτο-υπογεγραμμένο: το ελέγχουμε με αποτύπωμα (pin) πιο κάτω
        if legacy_tls:
            # μόνο για το AX1800 (legacy_tls στο known.json): δέχεται HTTPS μόνο με μικρό κλειδί DH. Και πάλι κρυπτογραφημένο, ποτέ σκέτο HTTP.
            self.ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        self.token: str | None = None

    # ---------- HTTPS με έλεγχο αποτυπώματος ----------
    def _request(self, method: str, path: str, body: str | None = None) -> str:
        conn = http.client.HTTPSConnection(self.host, 443, timeout=self.timeout, context=self.ctx)
        try:
            conn.connect()
            self._check_pin(conn.sock.getpeercert(binary_form=True))
            headers = {"User-Agent": "Diktyo-check"}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
            conn.request(method, "/" + path.lstrip("/"), body=body, headers=headers)
            r = conn.getresponse()
            return r.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def _check_pin(self, der: bytes | None) -> None:
        if not der:
            raise RouterError("το router δεν έδωσε πιστοποιητικό")
        fp = hashlib.sha256(der).hexdigest()
        try:
            pinned = self.pin_file.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            pinned = ""
        except OSError:
            raise RouterError("δεν μπόρεσα να διαβάσω το αποτύπωμα του router") from None
        if not pinned:
            self.pin_file.parent.mkdir(parents=True, exist_ok=True)
            self.pin_file.write_text(fp, encoding="ascii")      # πρώτη φορά: το εμπιστευόμαστε και το κρατάμε
        elif pinned != fp:
            raise CertChanged("το πιστοποιητικό του router άλλαξε: δεν έστειλα τον κωδικό")

    def _json(self, method: str, path: str, body: str | None = None) -> dict:
        txt = self._request(method, path, body)
        try:
            return json.loads(txt)
        except json.JSONDecodeError:
            raise RouterError("το router απάντησε κάτι που δεν καταλαβαίνω") from None

    # ---------- σύνδεση / αποσύνδεση ----------
    def login(self, password: str) -> None:
        html = self._request("GET", "cgi-bin/luci/web")
        key, device_id = parse_login_page(html)
        try:
            sha256 = int(self._json("GET", "cgi-bin/luci/api/xqsystem/init_info").get("newEncryptMode") or 0) == 1
        except (RouterError, ValueError, TypeError):
            sha256 = "newEncryptMode == 1" in html and "SHA256" in html
        nonce = make_nonce(device_id)
        body = urllib.parse.urlencode({"username": "admin", "password": password_hash(password, key, nonce, sha256),
                                       "logtype": "2", "nonce": nonce})
        r = self._json("POST", "cgi-bin/luci/api/xqsystem/login", body)
        if r.get("code") == 0 and r.get("token"):
            self.token = str(r["token"])
            return
        # κάθε άρνηση (λάθος κωδικός, κλείδωμα, όριο) = BadPassword: ο κωδικός σβήνεται, ώστε να μην ξαναδοκιμάζει κάθε φορά
        raise BadPassword(f"το router δεν δέχτηκε τον κωδικό (κωδικός απάντησης {r.get('code')})")

    def logout(self) -> None:
        if self.token:
            try:
                self._request("GET", f"cgi-bin/luci/;stok={self.token}/web/logout")
            except Exception:
                pass
            self.token = None

    # ---------- ανάγνωση ----------
    def read(self, name: str) -> dict | None:
        if not self.token:
            raise RouterError("δεν έχει γίνει σύνδεση")
        try:
            r = self._json("GET", f"cgi-bin/luci/;stok={self.token}/{self.apis[name]}")
        except (RouterError, OSError):
            return None
        return r if r.get("code") == 0 else None

    def read_all(self, password: str) -> dict:
        """Σύνδεση, όλα τα στοιχεία, αποσύνδεση. Ένα λάθος σε ένα κομμάτι δεν χαλάει τα άλλα."""
        self.login(password)
        try:
            return {name: self.read(name) for name in self.apis}
        finally:
            self.logout()


# Κόμβοι mesh (ίδιος κωδικός με το κύριο router): κατάσταση + σήμα των δικών τους συσκευών.
# Ποτέ reboot/reset/set_*. ΟΧΙ wifi_detail_all / newstatus: γυρίζουν τον κωδικό του Wi-Fi σε καθαρό κείμενο.
NODE_APIS = {"status": "api/misystem/status",      # upTime, cpu, mem, έκδοση υλικολογισμικού
             "wcd": "api/xqnetwork/wifi_connect_devices"}   # σήμα των δικών του συσκευών
