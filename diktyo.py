"""«Δίκτυο»: έλεγχος του σπιτιού με ένα κλικ (εικονίδιο στην επιφάνεια εργασίας, τρέχει με pythonw).
Δείχνει αμέσως τον τελευταίο έλεγχο και σε λίγα δευτερόλεπτα τον ανανεώνει. Σχέδιο: «το σπίτι τη νύχτα».
Μόνο ανάγνωση: δεν αλλάζει τίποτα σε router ή συσκευές. Το speedtest τρέχει μόνο με το κουμπί."""
import ctypes
import datetime as dt
import math
import os
import pathlib
import sys
import threading
import time
import tkinter as tk
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageTk
import tkinter.font as tkfont

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))      # τρέχει με -I, που δεν βάζει μόνο του τον φάκελο του αρχείου

from netcheck import details, i18n, logic, notify, observations, overview, run, secret, theme  # noqa: E402

ICON = ROOT / "diktyo.ico"
LOCK = ROOT / "data" / "diktyo.lock"
ASKED = ROOT / "data" / "asked_password.flag"
UI = ROOT / "data" / "ui.json"          # ρυθμίσεις οθόνης (π.χ. αυτόματος έλεγχος)
AUTO_MS = 10 * 60 * 1000                # αυτόματος έλεγχος κάθε 10 λεπτά (όχι συχνότερα: κάθε φορά γίνεται σύνδεση στο router)

# ---------- παλέτα (στο netcheck/theme.py, κοινή για όλα τα παράθυρα) ----------
# «Το σπίτι τη νύχτα» (18/12/2026): νυχτερινό μπλε, όχι μαύρο, και το ζεστό φως των παραθύρων για ό,τι μετράει.
BG, PANEL, ROW_ALT = theme.BG, theme.PANEL, theme.ROW_ALT
LINE, TRACK, BAR_EMPTY = theme.LINE, theme.TRACK, theme.BAR_EMPTY
LAMP, SKY = theme.LAMP, theme.SKY
INK, MUTED, FAINT = theme.INK, theme.MUTED, theme.FAINT
POS, WARN, NEG, GREYC = theme.POS, theme.WARN, theme.NEG, theme.GREY
GLASS_BTN, GLASS_HOVER, GLASS_ON = theme.GLASS_BTN, theme.GLASS_HOVER, theme.GLASS_ON
GLASS_EDGE, GLASS_WELL, CLEAR, WIRE = theme.GLASS_EDGE, theme.GLASS_WELL, theme.CLEAR, theme.WIRE
HUD, TEXT = "Segoe UI Variable Display", "Segoe UI Variable Text"
COL = {logic.OK: POS, logic.WARN: WARN, logic.BAD: NEG, logic.GREY: GREYC}
SIGN = {logic.OK: "✓", logic.WARN: "!", logic.BAD: "✕", logic.GREY: "○"}
MONTHS_SHORT = ["Ιαν", "Φεβ", "Μαρ", "Απρ", "Μαΐ", "Ιουν", "Ιουλ", "Αυγ", "Σεπ", "Οκτ", "Νοε", "Δεκ"]
STEPS = (("routers", "router"), ("internet", "ίντερνετ"), ("ha", "Home Assistant"), ("devices", "συσκευές"), ("router", "στοιχεία από το router"))
LABELS = {"ΣΤΟΙΧΕΙΑ ROUTER": "Ανάγνωση", "ΚΑΤΑΣΤΑΣΗ": "Κατάσταση", "ΠΡΟΣ ΚΟΜΒΟ": "Συνδέεται σε", "ΣΥΝΔΕΣΗ MESH": "Σήμα mesh",
          "ΛΕΙΤΟΥΡΓΙΑ": "Λειτουργία", "MESH · 24 ΩΡΕΣ": "Mesh, 24 ώρες", "ΚΟΜΒΟΣ · 24 ΩΡΕΣ": "Router, 24 ώρες", "PING": "Απόκριση",
          "ΜΕΣΩ": "Router", "ΣΗΜΑ": "Σήμα", "ΣΗΜΑ · 24 ΩΡΕΣ": "Σήμα, 24 ώρες", "ΑΛΛΑΓΕΣ · 24 ΩΡΕΣ": "Αλλαγές, 24 ώρες",
          "ΣΥΝΔΕΔΕΜΕΝΗ": "Συνδεδεμένη", "ΠΡΩΤΟΕΙΔΑ": "Πρώτη φορά", "ΣΥΝΟΛΟ": "Σύνολο", "ΑΤΟΜΟ": "Άτομο"}


def when(iso: str | None) -> str:
    if not iso:
        return "ποτέ"
    t = dt.datetime.fromisoformat(iso)
    days = (dt.date.today() - t.date()).days
    day = "σήμερα" if days == 0 else "χθες" if days == 1 else f"{t.day} {MONTHS_SHORT[t.month - 1]}"
    return f"{day} {t:%H:%M}"


def mix(c1: str, c2: str, t: float) -> str:
    """Ανάμειξη δύο χρωμάτων (για «λάμψη» χωρίς διαφάνεια)."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(a, b))


def alpha(c: str, a: float) -> str:
    """Το χρώμα με διαφάνεια (#RRGGBBAA), για rrect/aa_oval."""
    return f"{c}{round(a * 255):02X}"


# ---------- ένα παράθυρο τη φορά ----------
def pid_alive(pid: int) -> bool:
    k = ctypes.windll.kernel32
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    code = ctypes.c_ulong()
    ok = k.GetExitCodeProcess(h, ctypes.byref(code))
    k.CloseHandle(h)
    return bool(ok) and code.value == 259


def take_lock() -> bool:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode()); os.close(fd)
            return True
        except FileExistsError:
            try:
                other = int(LOCK.read_text().strip() or 0)
            except (OSError, ValueError):
                other = 0
            if other and pid_alive(other):
                return False
            LOCK.unlink(missing_ok=True)
    return False


def drop_lock() -> None:
    try:
        if LOCK.read_text().strip() == str(os.getpid()):
            LOCK.unlink()
    except OSError:
        pass


class Dash:
    W, H = 1440, 886

    def __init__(self) -> None:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        i18n.set_lang(run.load_json(UI, {}).get("lang") or "en")   # προεπιλογή: αγγλικά· ελληνικά από το «•••»
        i18n.install_tk_hook()
        self.w = tk.Tk()
        self.w.title("Δίκτυο")
        self.w.configure(bg=BG)
        self.w.resizable(False, False)
        if ICON.exists():
            try:
                self.w.iconbitmap(str(ICON))
            except tk.TclError:
                pass
        self.dark_titlebar(self.w)
        dpi = self.w.winfo_fpixels("1i") / 96
        fit = min((self.w.winfo_screenwidth() - 40) / self.W, (self.w.winfo_screenheight() - 90) / self.H)
        self.S = min(dpi, fit)
        cw, ch = self.s(self.W), self.s(self.H)
        self.S_win = self.S
        self.full = False
        self.wall = tk.Label(self.w, bg=BG, bd=0, highlightthickness=0)      # φόντο γύρω από τον καμβά, μόνο σε πλήρη οθόνη
        self.c = tk.Canvas(self.w, width=cw, height=ch, bg=BG, highlightthickness=0)
        self.c.pack(expand=True)
        self.win_geometry = f"{cw}x{ch}+{max(0, (self.w.winfo_screenwidth() - cw) // 2)}+{max(0, (self.w.winfo_screenheight() - ch) // 2 - 30)}"
        self.w.geometry(self.win_geometry)
        self.w.bind("<Escape>", lambda e: self.toggle_full() if self.full else self.close())
        self.w.bind("<F11>", lambda e: self.toggle_full())
        self.w.bind("<Control-f>", lambda e: overview.search(self) if self.report else None)
        self.w.bind("<MouseWheel>", self.on_wheel)
        self.w.bind("<F5>", lambda e: self.start_check("Ελέγχω…") if not (self.busy or self.speed_phase or self.dialog) else None)
        for key, step in (("Up", -1), ("Down", 1), ("Prior", -10), ("Next", 10)):
            self.w.bind(f"<{key}>", lambda e, n=step: self.scroll(n))
        self.w.protocol("WM_DELETE_WINDOW", self.close)
        self.report = run.load_json(run.LAST, None)
        self.speed = run.last_speed()
        self.speeds = run.speed_history()
        self.presence = run.presence_tail()
        self.week = run.history_tail(None)
        self.observations = self.read_observations()
        self.failed = self.closing = False
        self.popup = None
        self._dirty = self._ask_pw = False     # αιτήματα από τα νήματα του παρασκηνίου (βλ. redraw/animate)
        self.filter, self.offset, self.list_box = "all", 0, None
        self.max_offset = 0
        self.auto = bool(run.load_json(UI, {}).get("auto", False))
        self.last_done = time.monotonic()
        self.speed_phase = None
        self.steps = {k: None for k, _ in STEPS}
        self.status, self.status_ok = "Ξεκινάω…", None
        self.busy = True
        self.dialog = None
        self.spin = 0
        self._fonts: dict = {}
        self._aa_cache: dict = {}
        self._bg_cache: dict = {}
        self.path_x, self.path_y = None, 0
        self._aa_keep: list = []
        self._cmds: list = []
        self.render()

    @staticmethod
    def read_observations():
        try:
            return observations.tail(run.OBSERVATIONS)
        except OSError:
            return []

    @staticmethod
    def dark_titlebar(win) -> None:
        """Σκούρα μπάρα τίτλου στα Windows 11 (αν δεν γίνεται, απλώς μένει η κανονική)."""
        try:
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
            val = ctypes.c_int(1)                          # σκούρα μπάρα τίτλου
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(val), ctypes.sizeof(val))
        except Exception:
            pass

    # ---------- βοηθητικά σχεδίου ----------
    # Λείοι κύκλοι/τόξα: ο καμβάς του Tk δεν κάνει εξομάλυνση, οπότε τα σχεδιάζουμε με το PIL
    # σε 4πλάσια ανάλυση, τα μικραίνουμε (LANCZOS) και τα βάζουμε ως εικόνα. Ίδια υπογραφή με create_oval/arc.
    SS = 4

    def _aa_img(self, kind, x0, y0, x1, y1, fill="", outline="black", width=1, start=0.0, extent=90.0, style="pieslice", **_kw):
        x0, x1 = sorted((x0, x1)); y0, y1 = sorted((y0, y1))
        w, h = x1 - x0, y1 - y0
        wd = (width or 0) if outline else 0
        pad = int(math.ceil(wd / 2)) + 2
        key = (kind, round(w, 1), round(h, 1), fill, outline, wd, round(start, 1), round(extent, 1), style)
        img = self._aa_cache.get(key)
        if img is None:
            if len(self._aa_cache) > 3000:
                self._aa_cache.clear()
            k = self.SS
            W, H = int((w + 2 * pad) * k), int((h + 2 * pad) * k)
            im = Image.new("RGBA", (max(W, 1), max(H, 1)), (0, 0, 0, 0))
            d = ImageDraw.Draw(im)
            ox, oy = pad * k, pad * k
            bb = [ox - wd * k / 2, oy - wd * k / 2, ox + w * k + wd * k / 2, oy + h * k + wd * k / 2] if wd else [ox, oy, ox + w * k, oy + h * k]
            lw = max(1, int(round(wd * k)))
            if kind == "round":
                d.rounded_rectangle([ox, oy, ox + w * k, oy + h * k], radius=int(style) * k, fill=fill or None, outline=outline or None, width=lw if wd else 0)
            elif kind == "oval":
                if fill:
                    d.ellipse([ox, oy, ox + w * k, oy + h * k], fill=fill)
                if wd:
                    d.ellipse(bb, outline=outline, width=lw)
            else:                                    # Tk: γωνίες αριστερόστροφα από τις 3· PIL: δεξιόστροφα
                a0, a1 = (-(start + extent), -start) if extent > 0 else (-start, -(start + extent))
                if style == "arc":
                    if wd:
                        d.arc(bb, a0, a1, fill=outline, width=lw)
                else:
                    d.pieslice([ox, oy, ox + w * k, oy + h * k], a0, a1, fill=fill or None, outline=outline or None)
            img = ImageTk.PhotoImage(im.resize((max(1, W // k), max(1, H // k)), Image.LANCZOS))
            self._aa_cache[key] = img
        return self.c.create_image(x0 - pad, y0 - pad, image=img, anchor="nw", tags=_kw.get("tags", ()))

    def aa_line(self, x1, y1, x2, y2, color, wd=1.0, dash=None):
        """Λεία χοντρή γραμμή (λογικές συντεταγμένες, όπως η line). dash=(γεμάτο, κενό)."""
        k, S = self.SS, self.S
        pad = wd * S / 2 + 2
        X0, Y0 = min(x1, x2) * S - pad, min(y1, y2) * S - pad
        W, H = abs(x2 - x1) * S + 2 * pad, abs(y2 - y1) * S + 2 * pad
        im = Image.new("RGBA", (max(1, int(W * k)), max(1, int(H * k))), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        ax, ay, bx, by = (x1 * S - X0) * k, (y1 * S - Y0) * k, (x2 * S - X0) * k, (y2 * S - Y0) * k
        lw = max(1, int(round(wd * S * k)))
        if dash:
            ln = math.hypot(bx - ax, by - ay) or 1
            on, off = dash[0] * S * k, dash[1] * S * k
            t = 0.0
            while t < ln:
                e = min(t + on, ln)
                d.line([ax + (bx - ax) * t / ln, ay + (by - ay) * t / ln, ax + (bx - ax) * e / ln, ay + (by - ay) * e / ln], fill=color, width=lw)
                t = e + off
        else:
            d.line([ax, ay, bx, by], fill=color, width=lw)
        img = ImageTk.PhotoImage(im.resize((max(1, int(W)), max(1, int(H))), Image.LANCZOS))
        self._aa_keep.append(img)                       # κρατάμε αναφορά μέχρι το επόμενο render
        return self.c.create_image(int(X0), int(Y0), image=img, anchor="nw")

    def aa_oval(self, x0, y0, x1, y1, **kw):
        return self._aa_img("oval", x0, y0, x1, y1, **kw)

    def s(self, v: float) -> int:
        return int(round(v * self.S))

    def f(self, size, weight="normal", family=TEXT):
        return (family, -self.s(size), weight)

    def text(self, x, y, t, size=13, color=INK, weight="normal", anchor="nw", family=TEXT):
        return self.c.create_text(self.s(x), self.s(y), text=t, fill=color, font=self.f(size, weight, family), anchor=anchor)

    def fit(self, t: str, size: int, maxw: float, weight="normal", family=TEXT) -> str:
        key = (size, weight, family)
        fnt = self._fonts.get(key) or self._fonts.setdefault(key, tkfont.Font(root=self.w, font=self.f(size, weight, family)))
        lim = self.s(maxw)
        t = " ".join((i18n.tr(t) or "").split())
        if fnt.measure(t) <= lim:
            return t
        while t and fnt.measure(t + "…") > lim:
            t = t[:-1]
        return t.rstrip() + "…"

    def width(self, item) -> float:
        b = self.c.bbox(item)
        return (b[2] - b[0]) / self.S if b else 0

    def line(self, x1, y1, x2, y2, color, w=1.0, **kw):
        return self.c.create_line(self.s(x1), self.s(y1), self.s(x2), self.s(y2), fill=color, width=max(1, self.s(w)), **kw)

    # ---------- σχέδιο: «το σπίτι τη νύχτα» (18/12) ----------
    def rrect(self, x, y, w, h, r, fill="", outline="", wd=1):
        """Λείο ορθογώνιο με στρογγυλές γωνίες."""
        return self._aa_img("round", self.s(x), self.s(y), self.s(x + w), self.s(y + h), fill=fill, outline=outline,
                            width=max(1, self.s(wd)), style=str(self.s(r)))

    # Οι γυάλινες κάρτες (x, y, πλάτος, ύψος): διαδρομή, συσκευές, ταχύτητα, σπίτι
    CARDS = ((24, 132, 1392, 154), (24, 298, 880, 540), (924, 298, 492, 264), (924, 574, 492, 264))

    def backdrop(self, cards: bool):
        """Φόντο και γυάλινες κάρτες σε ΜΙΑ εικόνα. Φτιάχνεται μία φορά ανά μέγεθος, όχι σε κάθε σχεδίαση."""
        key = (self.s(self.W), self.s(self.H), cards, self.full)
        if key in self._bg_cache:
            return self._bg_cache[key]
        gx = max(0, (self.w.winfo_screenwidth() - key[0]) // 2) if self.full else 0      # πλήρης οθόνη: το φόντο φτάνει ως τις άκρες
        gy = max(0, (self.w.winfo_screenheight() - key[1]) // 2) if self.full else 0
        W, H = key[0] + 2 * gx, key[1] + 2 * gy
        q = 8                                                   # τα θολά φώτα σε μικρή εικόνα: ίδιο αποτέλεσμα, πολύ πιο γρήγορα
        im = Image.new("RGB", (W // q, H // q), BG)
        for cx, cy, r, col, a in ((0.10, 0.10, 0.30, "#3B6EA8", 0.60), (0.55, 0.42, 0.26, "#5A4A9C", 0.50), (0.93, 0.12, 0.24, "#B98545", 0.38),
                                  (0.20, 0.95, 0.30, "#1F7F86", 0.50), (0.88, 0.92, 0.28, "#3F62B0", 0.55)):
            m = Image.new("L", im.size, 0)
            rr = r * W / q
            ImageDraw.Draw(m).ellipse([cx * W / q - rr, cy * H / q - rr, cx * W / q + rr, cy * H / q + rr], fill=int(255 * a))
            im.paste(Image.new("RGB", im.size, col), (0, 0), m.filter(ImageFilter.GaussianBlur(rr * 0.5)))
        im = im.resize((W, H), Image.BICUBIC)
        lights = Image.new("RGBA", (W, H), (0, 0, 0, 0))         # μακρινά φώτα: καθαρά έξω, θολά πίσω από το γυαλί
        d = ImageDraw.Draw(lights)
        for x, y, r, col, a in ((470, 300, 40, LAMP, 34), (905, 440, 46, SKY, 40), (912, 760, 34, LAMP, 40),
                                (690, 292, 26, LAMP, 34), (1180, 290, 38, SKY, 38), (1425, 640, 40, LAMP, 34), (1010, 566, 30, LAMP, 34)):
            d.ellipse([gx + self.s(x - r), gy + self.s(y - r), gx + self.s(x + r), gy + self.s(y + r)], fill=alpha(col, a / 255))
        im.paste(lights, (0, 0), lights.filter(ImageFilter.GaussianBlur(self.S)))
        if self.full:
            self._wall_img = ImageTk.PhotoImage(im)
            self.wall.config(image=self._wall_img)
            self.wall.place(x=0, y=0)
            W, H = key[:2]
            im = im.crop((gx, gy, gx + W, gy + H))
        if cards:
            frost = im.filter(ImageFilter.GaussianBlur(self.s(16)))
            frost = Image.blend(frost, Image.new("RGB", (W, H), "#1B2636"), 0.46)      # σκούρα απόχρωση, να διαβάζονται τα γράμματα
            frost = Image.blend(frost, Image.new("RGB", (W, H), "#FFFFFF"), 0.045)
            k = 2
            for x, y, w, h in self.CARDS:
                box = [self.s(x), self.s(y), self.s(x + w), self.s(y + h)]
                sh = Image.new("L", (W, H), 0)                  # σκιά
                ImageDraw.Draw(sh).rounded_rectangle([box[0], box[1] + self.s(5), box[2], box[3] + self.s(5)], self.s(18), fill=95)
                im.paste(Image.new("RGB", (W, H), "#070B12"), (0, 0), sh.filter(ImageFilter.GaussianBlur(self.s(9))))
                size = (box[2] - box[0], box[3] - box[1])
                m = Image.new("L", (size[0] * k, size[1] * k), 0)
                ImageDraw.Draw(m).rounded_rectangle([0, 0, size[0] * k - 1, size[1] * k - 1], self.s(18) * k, fill=255)
                im.paste(frost.crop(box), box[:2], m.resize(size, Image.LANCZOS))
                e = Image.new("L", m.size, 0)                   # φωτεινή ακμή: δυνατή πάνω, σβήνει προς τα κάτω
                ImageDraw.Draw(e).rounded_rectangle([0, 0, size[0] * k - 1, size[1] * k - 1], self.s(18) * k, outline=255, width=max(2, self.s(1.2) * k))
                fade = Image.linear_gradient("L").resize(size).point(lambda v: 105 - v * 75 // 255)
                im.paste(Image.new("RGB", size, "#FFFFFF"), box[:2], ImageChops.multiply(e.resize(size, Image.LANCZOS), fade))
        self._bg_cache = {k2: v for k2, v in self._bg_cache.items() if k2[:2] == key[:2]}
        self._bg_cache[key] = ImageTk.PhotoImage(im)
        return self._bg_cache[key]

    def button(self, x, y, w, label, cb, enabled=True, primary=False):
        """Κουμπί. Το φωτεινό (primary) είναι ένα σε όλη την οθόνη."""
        h = 40
        if not enabled:
            self.rrect(x, y, w, h, 10, outline=LINE)
            self.text(x + w / 2, y + h / 2, label, 14, FAINT, "bold", anchor="center")
            return
        hi = self.rrect(x, y, w, h, 10, fill=mix(LAMP, "#FFFFFF", 0.3) if primary else alpha("#FFFFFF", 0.22), outline="" if primary else GLASS_EDGE)
        lo = self.rrect(x, y, w, h, 10, fill=LAMP if primary else GLASS_BTN, outline="" if primary else GLASS_EDGE)
        hit = self.rrect(x, y, w, h, 10, fill=CLEAR)             # αόρατο: πιάνει το ποντίκι όσο αλλάζουν τα από κάτω
        self.c.itemconfig(hi, state="hidden")
        lab = self.text(x + w / 2, y + h / 2, label, 14, BG if primary else INK, "bold", anchor="center")
        tag = f"btn_{label}"
        self.clickable(tag, cb, hit, lab)
        self.bind_item(tag, "<Enter>", lambda e: (self.c.itemconfig(hi, state="normal"), self.c.itemconfig(lo, state="hidden"), self.c.config(cursor="hand2")))
        self.bind_item(tag, "<Leave>", lambda e: (self.c.itemconfig(hi, state="hidden"), self.c.itemconfig(lo, state="normal"), self.c.config(cursor="")))

    def render(self) -> None:
        self.c.delete("all")
        for cmd in self._cmds:              # αλλιώς κάθε σχεδίαση αφήνει πίσω ~84 KB (μετρήθηκε 18/12)
            self.c.deletecommand(cmd)
        self._cmds, self._aa_keep = [], []
        self.path_x = None
        r = self.report
        self.c.create_image(0, 0, image=self.backdrop(bool(r)), anchor="nw")
        self.header(r)
        top, h = 298, 540
        if r:
            self.path(48, 150, r)
            self.devices_list(24, top, 880, h, r)
            self.side(944, top, 452, r)
        else:
            self.text(24, 160, "Πρώτος έλεγχος, περίμενε λίγο…", 15, MUTED)
        self.footer(854)
        self.draw_pulse()

    # ---------- πάνω: μια φράση και τα κουμπιά ----------
    def header(self, r) -> None:
        room = 960
        if self.busy:
            now = [label for key, label in STEPS if self.steps[key] == "run"]
            title, col = "Ελέγχω το σπίτι…", INK
            sub = ("Κοιτάω: " + ", ".join(now)) if now else "Ξεκινάω τον έλεγχο"
            if r:
                sub += f". Από κάτω είναι ο προηγούμενος, {when(r.get('time'))}"
        elif self.failed:
            title, col = "Ο έλεγχος δεν ολοκληρώθηκε", NEG
            sub = f"Βλέπεις τα προηγούμενα στοιχεία, {when(r.get('time'))}. Πάτα «Έλεγχος τώρα» για νέα προσπάθεια" if r else "Πάτα «Έλεγχος τώρα» για νέα προσπάθεια"
        elif r:
            v = r["verdict"]
            title, sub = v["text"], v["sub"]
            col = {logic.WARN: WARN, logic.BAD: NEG}.get(v["state"], INK)
        else:
            title, sub, col = "Δίκτυο", "Δεν υπάρχουν στοιχεία ακόμα", INK
        self.text(22, 24, self.fit(title, 38, room, "bold", HUD), 38, col, "bold", family=HUD)
        # ως δύο γραμμές (χωράνε ως τη διαδρομή), για να μη χάνονται τα θέματα όταν είναι πολλά
        self.c.create_text(self.s(24), self.s(82), text=self.fit(sub, 15, room * 1.85), fill=MUTED, font=self.f(15),
                           anchor="nw", width=self.s(room))
        idle = not self.busy and not self.speed_phase
        self.button(1066, 36, 154, "Έλεγχος τώρα", lambda: self.start_check("Ελέγχω…"), idle and not self.dialog, primary=True)
        self.button(1230, 36, 122, "Speedtest", self.start_speedtest, idle)
        self.button(1362, 36, 54, "•••", self.open_menu)

    def open_menu(self) -> None:
        """Όσα δεν χρειάζονται κάθε μέρα."""
        idle = not self.busy and not self.speed_phase
        m = tk.Menu(self.w, tearoff=0, bg=PANEL, fg=INK, activebackground=TRACK, activeforeground=INK, disabledforeground=FAINT,
                    font=self.f(13), bd=0, relief="flat")
        m.add_command(label=("✓  " if self.auto else "     ") + "Αυτόματος έλεγχος κάθε 10 λεπτά", command=self.toggle_auto)
        m.add_command(label="     Πλήρης οθόνη", accelerator="F11", command=self.toggle_full)
        m.add_separator()
        m.add_command(label="     Σελίδα του router στον browser", command=self.open_router)
        m.add_command(label="     Αντιγραφή σύνοψης", command=self.copy_summary, state="normal" if self.report else "disabled")
        m.add_command(label="     Κωδικός router", command=self.password_dialog, state="normal" if idle else "disabled")
        m.add_command(label=("✓  " if run.HA_TOKEN.exists() and run.read_config().get("ha_notify") else "     ") + "Ειδοποιήσεις στο κινητό",
                      command=self.notify_dialog, state="normal" if idle else "disabled")
        m.add_command(label="     English / Ελληνικά", command=self.toggle_lang)
        m.add_separator()
        m.add_command(label="     Κλείσιμο", command=self.close)
        try:
            m.tk_popup(self.c.winfo_rootx() + self.s(1140), self.c.winfo_rooty() + self.s(82))
        finally:
            m.grab_release()

    # ---------- η διαδρομή: ίντερνετ → κάθε router, με τη σειρά που συνδέονται ----------
    def window_icon(self, x, y, state) -> None:
        """Ένα παράθυρο του σπιτιού: αναμμένο = απαντά, σκοτεινό = όχι."""
        lit = {logic.OK: LAMP, logic.WARN: WARN}.get(state)
        if lit:
            for pad, k in ((9, 0.90), (5, 0.80)):              # το φως που βγαίνει έξω
                self.rrect(x - pad, y - pad, 46 + 2 * pad, 46 + 2 * pad, 9 + pad, fill=alpha(lit, 1 - k))
        self.rrect(x, y, 46, 46, 9, fill=lit or GLASS_WELL, outline=lit or COL.get(state, GREYC), wd=2)
        if state == logic.OK:                                  # κάσα του παραθύρου
            self.line(x + 23, y + 5, x + 23, y + 41, mix(LAMP, BG, 0.55), 2.5)
            self.line(x + 5, y + 20, x + 41, y + 20, mix(LAMP, BG, 0.55), 2.5)
        else:
            self.text(x + 23, y + 22, SIGN.get(state, "?") if state != logic.GREY else "?", 20, BG if lit else COL.get(state, GREYC), "bold", anchor="center")

    def path(self, x, y, r) -> None:
        nodes, net, rt = r["nodes"], r["internet"], r.get("router", {})
        step = min(282, (self.W - 88) / (len(nodes) + 1))
        by_key = {n["key"]: n for n in nodes}
        items = [it for g in ("known", "unknown", "private") for it in r["devices"].get(g, []) if not it.get("is_router")]
        self.path_x = [x + i * step + 23 for i in range(len(nodes) + 1)]
        self.path_y = y + 23
        for i, n in enumerate(nodes):                          # πρώτα οι γραμμές, να μένουν πίσω
            x1, x2 = x + i * step + 62, x + (i + 1) * step - 16
            sig = n.get("sig") or {}
            broken = n["state"] == logic.BAD or (not i and net["state"] == logic.BAD)
            parent = by_key.get(n.get("parent"))
            skip = bool(i and parent and parent is not nodes[i - 1])   # δεν πιάνει από τον διπλανό του (π.χ. ένας κόμβος που πιάνει από το κύριο router)
            col = NEG if broken or sig.get("state") == logic.BAD else WARN if sig.get("state") == logic.WARN else WIRE
            dash = (4, 4) if broken else (2, 6) if skip else None
            self.line(x1, y + 23, x2, y + 23, col, 3, **({"dash": dash} if dash else {}))
            if sig.get("bars") and sig.get("state") != logic.GREY:
                self.signal_bars((x1 + x2) / 2 - 8, y, sig)
            note = {logic.BAD: "κακό σήμα", logic.GREY: "δεν το δείχνει το κύριο router"}.get(sig.get("state"))
            if skip:
                note = f"πιάνει από {parent['name']}"
            if note:
                self.text((x1 + x2) / 2, y + 32, self.fit(note, 12, x2 - x1), 12, NEG if note == "κακό σήμα" else MUTED, anchor="n")
        # ίντερνετ: στρογγυλό, γιατί δεν είναι δωμάτιο του σπιτιού
        lit = {logic.OK: LAMP, logic.WARN: WARN}.get(net["state"])
        a = self.aa_oval(self.s(x), self.s(y), self.s(x + 46), self.s(y + 46), fill=alpha(lit, 0.2) if lit else GLASS_WELL,
                         outline=lit or COL.get(net["state"], GREYC), width=max(2, self.s(2)))
        inner = lit or COL.get(net["state"], GREYC)
        b = self.aa_oval(self.s(x + 14), self.s(y), self.s(x + 32), self.s(y + 46), outline=inner, width=max(1, self.s(1.5)))
        d = self.line(x + 1, y + 23, x + 45, y + 23, inner, 1.5)
        txt = [self.text(x, y + 60, "Ίντερνετ", 17, INK, "bold"),
               self.text(x, y + 85, self.fit(net["text"].replace(" · ", ", "), 13, step - 24), 13, MUTED if net["state"] == logic.OK else COL.get(net["state"], MUTED))]
        if "now_down" in rt:
            use = f"↓ {rt['now_down']:g}   ↑ {rt.get('now_up', 0):g} Mbps τώρα"
            txt.append(self.text(x, y + 105, use.replace(".", ","), 13, MUTED))
        self.clickable("path_net", self.internet_popup, a, b, d, *txt)
        for i, n in enumerate(nodes):
            nx = x + (i + 1) * step
            mark = self.c.create_line(0, 0, 0, 0)
            self.window_icon(nx, y, n["state"])
            self.text(nx, y + 60, self.fit(n["name"], 17, step - 20, "bold"), 17, INK, "bold")
            limited = n.get("login") in ("error", "partial", "cert", "badpass")
            sub = n["text"].replace(" · ", ", ") + (", ελλιπή στοιχεία" if limited else "")
            self.text(nx, y + 85, self.fit(sub, 13, step - 20), 13, WARN if limited else MUTED if n["state"] == logic.OK else COL.get(n["state"], MUTED))
            cnt = sum(it.get("via_key") == n["key"] for it in items)
            self.text(nx, y + 105, "1 συσκευή" if cnt == 1 else f"{cnt} συσκευές" if cnt else "καμία συσκευή", 13, MUTED)
            self.clickable(f"node_{i}", lambda node=n: details.show_node(self, node), *(it for it in self.c.find_all() if it > mark))
            self.c.delete(mark)

    def internet_popup(self) -> None:
        net, rt = self.report["internet"], self.report.get("router", {})
        d = self.info_window("Ίντερνετ", f"Έλεγχος {when(self.report.get('time'))}")
        pct, checks = logic.uptime_pct(self.week, dt.datetime.now())
        rows = [("Κατάσταση", net["text"]), ("Απόκριση", logic.fmt_ms(net.get("ms"))), ("Διακύμανση", logic.fmt_ms(net.get("jitter"))),
                ("Απώλειες", "—" if net.get("loss") is None else f"{net['loss']}%"), ("DNS", logic.fmt_ms(net.get("dns_ms"))),
                ("7 ημέρες", "Χωρίς στοιχεία" if pct is None else f"{pct:g}% χωρίς διακοπή, σε {checks} ελέγχους")]
        if rt.get("wan_up_days") is not None:
            rows.append(("Σύνδεση", f"{rt['wan_up_days']} μέρες χωρίς αποσύνδεση"))
        self.kv(d, rows)

    def draw_pulse(self) -> None:
        """Όσο ελέγχει, ένα φως ταξιδεύει στη διαδρομή (στο speedtest μόνο ίντερνετ → κύριο router)."""
        self.c.delete("pulse")
        if not self.path_x or not (self.busy or self.speed_phase):
            return
        xs = self.path_x if self.busy else self.path_x[:2]
        t = (self.spin % 100) / 100 * (len(xs) - 1)
        i = min(int(t), len(xs) - 2)
        k = t - i
        a, b = xs[i] + 40, xs[i + 1] - 40                      # μόνο πάνω στη γραμμή, όχι πάνω στα παράθυρα
        px, py = a + (b - a) * k, self.path_y
        for rr, m in ((9, 0.75), (4.5, 0)):
            self.aa_oval(self.s(px - rr), self.s(py - rr), self.s(px + rr), self.s(py + rr), fill=alpha(LAMP, 1 - m), outline="", tags=("pulse",))

    def signal_bars(self, x, y, sig) -> None:
        """Τρεις μπάρες σήματος (σαν του κινητού), γεμάτες όσο είναι το σήμα."""
        col = COL.get(sig["state"], POS)
        for i in range(3):
            bh = 5 + i * 4
            bx = x + i * 6
            self.c.create_rectangle(self.s(bx), self.s(y + 14 - bh), self.s(bx + 4), self.s(y + 14),
                                    fill=col if i < sig["bars"] else BAR_EMPTY, outline="")

    # ---------- οι συσκευές ----------
    def devices_list(self, x, y, w, h, r) -> None:
        dv = r["devices"]
        self.text(x + 24, y + 17, "Συσκευές", 21, INK, "bold", family=HUD)
        saved, tabs = self.filter, []
        off_label = "Αβέβαιες" if dv.get("source") == "pc" else "Εκτός"
        for key, label in (("all", "Μέσα"), ("unknown", "Άγνωστες"), ("weak", "Αδύναμο σήμα"), ("off", off_label)):
            self.filter = key
            tabs.append((key, label, len(self.device_rows(dv))))
        self.filter = saved
        tx = x + 150
        for key, label, n in tabs:
            on = key == self.filter
            warn = (key == "unknown" and any(u.get("new") for u in dv.get("unknown", []))) or (key == "weak" and n)
            lab = self.text(tx + 13, y + 33, f"{label}  {n}", 13, WARN if warn and not on else INK if on or n else FAINT, "bold", anchor="w")
            wdt = self.width(lab) + 26
            box = self.rrect(tx, y + 18, wdt, 30, 15, fill=GLASS_ON if on else CLEAR)
            self.c.tag_raise(lab)
            self.clickable(f"tab_{key}", lambda k=key: self.set_filter(k), box, lab)
            tx += wdt + 4
        box = self.rrect(x + w - 204, y + 17, 180, 32, 9, fill=GLASS_WELL)
        self.clickable("search", lambda: overview.search(self), box, self.text(x + w - 190, y + 33, "Αναζήτηση", 13, MUTED, anchor="w"),
                       self.text(x + w - 36, y + 33, "Ctrl+F", 12, FAINT, anchor="e"))
        for cx, t, anchor in ((x + 46, "Όνομα", "nw"), (x + 370, "Router", "nw"), (x + 540, "Σύνδεση", "nw"), (x + 650, "IP", "nw"),
                              (x + w - 28, "" if self.filter == "off" else "Μέσα εδώ και", "ne")):
            if self.filter != "off" or t == "Όνομα":
                self.text(cx, y + 66, t, 12, FAINT, anchor=anchor)
        rows = self.device_rows(dv)
        rh, top = 31, y + 90
        vis = int((y + h - 10 - top) // rh)
        self.max_offset = max(0, len(rows) - vis)
        self.offset = min(self.offset, self.max_offset)
        self.list_box = (x, top, x + w, top + vis * rh)
        for n, (item, kind) in enumerate(rows[self.offset:self.offset + vis]):
            yy, tag = top + n * rh, f"row{n}"
            mid = yy + rh / 2
            over = self.rrect(x + 12, yy, w - 36, rh, 8, fill=GLASS_HOVER)
            self.c.itemconfig(over, state="hidden")
            base = self.rrect(x + 12, yy, w - 36, rh, 8, fill=CLEAR)      # αόρατο: πιάνει το ποντίκι
            mark = base
            strange = kind in ("new", "unknown")
            col = WARN if strange else FAINT if kind == "off" else POS
            self.aa_oval(self.s(x + 26), self.s(mid - 4), self.s(x + 34), self.s(mid + 4), fill="" if kind == "off" else col, outline=col, width=max(1, self.s(1.5)))
            name = item.get("name") or ("Άγνωστη συσκευή" if strange else "Κινητό ή tablet")
            if kind == "new":
                name += " (νέα)"
            self.text(x + 46, mid, self.fit(name, 14, 310, "bold"), 14, WARN if strange else MUTED if kind == "off" else INK, "bold", anchor="w")
            if kind == "off":
                self.text(x + 370, mid, "δεν τη βρήκα σε αυτόν τον έλεγχο" if dv.get("source") == "pc" else "δεν είναι συνδεδεμένη", 13, FAINT, anchor="w")
            else:
                self.text(x + 370, mid, self.fit(item.get("via_name") or "—", 13, 160), 13, MUTED, anchor="w")
                band = self.text(x + 540, mid, item.get("band") or "—", 13, MUTED, anchor="w")
                ds = logic.device_signal(item.get("signal"))
                if ds:                                         # δίπλα στη ζώνη, όχι πάνω σε μακριά λέξη («επισκέπτες»)
                    self.signal_bars(max(x + 590, x + 540 + self.width(band) + 6), mid - 8, ds)
                self.text(x + 650, mid, item.get("ip") or "—", 13, MUTED, anchor="w")
                self.text(x + w - 28, mid, logic.duration(item.get("online_s") or 0) or "—", 13, MUTED, anchor="e")
            self.clickable(tag, lambda i=item: self.device_popup(i), base, *(it for it in self.c.find_all() if it > mark))
            self.bind_item(tag, "<Enter>", lambda e, b=over: (self.c.itemconfig(b, state="normal"), self.c.config(cursor="hand2")))
            self.bind_item(tag, "<Leave>", lambda e, b=over: (self.c.itemconfig(b, state="hidden"), self.c.config(cursor="")))
        if not rows:
            msg = {"unknown": "Καμία άγνωστη. Όλες οι συσκευές έχουν όνομα.", "weak": "Καμία. Όλες πιάνουν καλά."}.get(self.filter, "Καμία συσκευή εδώ.")
            self.text(x + 26, top + 8, msg, 14, MUTED)
        if self.max_offset:                                    # μπάρα κύλισης
            track = vis * rh
            size = max(30, track * vis / len(rows))
            self.rrect(x + w - 13, top + (track - size) * self.offset / self.max_offset, 5, size, 2.5, fill=LINE)

    # ---------- δεξιά: ταχύτητα και τα υπόλοιπα του σπιτιού ----------
    def side(self, x, y, w, r) -> None:
        line, sp = run.load_json(run.CONFIG, {}).get("line", {}), self.speed
        self.text(x, y + 17, "Ταχύτητα", 21, INK, "bold", family=HUD)
        phase = {"ping": "μετράω απόκριση…", "down": "μετράω κατέβασμα…", "up": "μετράω ανέβασμα…"}.get(self.speed_phase)
        self.text(x + w, y + 25, phase or (when(sp.get("time")) if sp else ""), 13, LAMP if phase else MUTED, anchor="ne")
        if sp and sp.get("ok"):
            for i, (k, word, col) in enumerate((("down", "κατέβασμα", LAMP), ("up", "ανέβασμα", SKY))):
                bx = x + i * (w / 2)
                num = self.text(bx, y + 52, f"{sp.get(k) or 0:.0f}", 40, col, "bold", family=HUD)
                tx = bx + self.width(num) + 8
                self.text(tx, y + 61, word, 13, INK)
                self.text(tx, y + 79, f"από {line.get(f'{k}_mbps') or '—'} Mbps", 13, MUTED)
        else:
            self.text(x, y + 62, self.fit((sp or {}).get("reason") or "Πάτα «Speedtest» για την πρώτη μέτρηση", 14, w), 14, WARN if sp else MUTED)
        self.speed_chart(x, y + 124, w, 122, line)
        yy = y + 292
        link = r.get("pc_link") or {}
        rows = [("Home Assistant", r["ha"]["state"], r["ha"]["text"])]
        if link.get("speed"):
            rows.append(("Καλώδιο PC", logic.OK if link["speed"].startswith("1 G") else logic.WARN, link["speed"]))
        rows += [(wv["name"], wv["state"], wv["text"]) for wv in r.get("watch") or []]
        status = r.get("router", {}).get("status")
        need = 29 * len(rows) + (30 if status in ("nokey", "badpass", "cert", "error") else 0)
        for name, st, txt in rows:                         # πόσο θα πιάσουν οι προειδοποιήσεις που πάνε σε δική τους γραμμή
            txt = txt.replace(" · ", ", ")
            if st in (logic.WARN, logic.BAD) and self.fit(txt, 13, w - 150) != i18n.tr(txt):
                need += 22 + (20 if self.fit(txt, 13, w) != i18n.tr(txt) else 0)
        people = (r.get("devices") or {}).get("people") or {}
        if yy + 96 + need > 838 - 8:                       # δεν χωράνε όλα στην κάρτα: οι προειδοποιήσεις έχουν προτεραιότητα
            people = {}
        if people:
            self.text(x, yy, "Ποιος είναι μέσα", 21, INK, "bold", family=HUD)
            yy += 40
        px = x
        for name, devs in people.items():
            on = sum(1 for d in devs if d["on"])
            lab = self.text(px + 14, yy + 16, f"{name}  {on}" if on else name, 14, INK if on else FAINT, "bold", anchor="w")
            wdt = self.width(lab) + 28
            box = self.rrect(px, yy, wdt, 32, 16, fill=GLASS_ON if on else CLEAR, outline=GLASS_EDGE)
            self.c.tag_raise(lab)
            self.clickable(f"person_{name}", lambda nm=name: self.person_popup(nm), box, lab)
            px += wdt + 8
        if people:
            yy += 56
        for name, st, txt in rows:
            lab = self.text(x, yy, name, 14, INK, "bold")
            txt, col = txt.replace(" · ", ", "), MUTED if st in (logic.OK, logic.GREY) else COL[st]
            room = w - self.width(lab) - 16
            if st in (logic.WARN, logic.BAD) and self.fit(txt, 13, room) != i18n.tr(txt):
                # προειδοποίηση που δεν χωράει: σε δική της γραμμή, ολόκληρη, για να μη χαθεί η οδηγία
                self.c.create_text(self.s(x), self.s(yy + 22), text=self.fit(txt, 13, w * 1.9), fill=col, font=self.f(13),
                                   anchor="nw", width=self.s(w))
                yy += 22 + (20 if self.fit(txt, 13, w) != i18n.tr(txt) else 0)
            else:
                self.text(x + w, yy + 1, self.fit(txt, 13, room), 13, col, anchor="ne")
            yy += 29
        msg = {"nokey": "Χωρίς τον κωδικό του router βλέπω λιγότερα. Βάλ' τον από το «•••».",
               "badpass": "Το router δεν δέχτηκε τον κωδικό και τον έσβησα. Βάλ' τον ξανά από το «•••».",
               "cert": "Το router έδειξε άλλο πιστοποιητικό, γι' αυτό δεν έστειλα κωδικό.",
               "error": "Το router δεν απάντησε στη σύνδεση."}.get(status)
        if msg:
            self.text(x, yy + 8, self.fit(msg, 13, w), 13, MUTED if status == "nokey" else WARN)

    def speed_chart(self, x, y, w, h, line) -> None:
        runs = [s for s in self.speeds if s.get("ok")][-20:]
        if len(runs) < 2:
            return
        plan = line.get("down_mbps") or 340
        top_v = max([plan] + [s.get("down") or 0 for s in runs]) * 1.05
        xs = [x + 4 + (w - 8) * i / (len(runs) - 1) for i in range(len(runs))]
        pts = {k: [y + h - h * (s.get(k) or 0) / top_v for s in runs] for k in ("down", "up")}
        py = y + h - h * plan / top_v
        self.line(x, py, x + w, py, LINE, 1, dash=(4, 4))
        self.text(x + w, py - 2, f"η γραμμή σου, {plan}", 12, FAINT, anchor="se")
        flat = lambda ys: [self.s(v) for xy in zip(xs, ys) for v in xy]        # noqa: E731
        X0, Y0, pw, ph = self.s(x), self.s(y), self.s(w), self.s(h)      # φως κάτω από τη γραμμή, σβήνει προς τα κάτω
        area = Image.new("L", (pw, ph), 0)
        poly = [self.s(xs[0]), self.s(y + h), *flat(pts["down"]), self.s(xs[-1]), self.s(y + h)]
        ImageDraw.Draw(area).polygon([(a - X0, b - Y0) for a, b in zip(poly[::2], poly[1::2])], fill=255)
        glow = Image.new("RGBA", (pw, ph), LAMP)
        glow.putalpha(ImageChops.multiply(area, Image.linear_gradient("L").resize((pw, ph)).point(lambda v: 80 - v * 70 // 255)))
        self._aa_keep.append(ImageTk.PhotoImage(glow))
        self.c.create_image(X0, Y0, image=self._aa_keep[-1], anchor="nw")
        self.line(x, y + h, x + w, y + h, LINE, 1)
        for k, col in (("up", SKY), ("down", LAMP)):
            for i in range(len(xs) - 1):
                self.aa_line(xs[i], pts[k][i], xs[i + 1], pts[k][i + 1], col, 2.5)
            rr = 5
            self.aa_oval(self.s(xs[-1] - rr), self.s(pts[k][-1] - rr), self.s(xs[-1] + rr), self.s(pts[k][-1] + rr), fill=col, outline=BG, width=max(1, self.s(2)))

    def footer(self, y) -> None:
        col = {True: MUTED, False: NEG, None: MUTED}[self.status_ok]
        auto = "Ελέγχω μόνος μου κάθε 10 λεπτά" if self.auto else "Ο αυτόματος έλεγχος είναι κλειστός"
        t = self.text(24, y, self.fit(self.status, 13, 620), 13, col)
        self.text(24 + self.width(t) + 24, y, auto, 13, FAINT)
        self.text(self.W - 24, y, "Δίκτυο", 13, FAINT, anchor="ne")

    # ---------- κέντρο: όλες οι συσκευές με φίλτρα ----------
    def device_rows(self, dv) -> list[tuple[dict, str]]:
        rows = ([(i, "new" if i.get("new") else "unknown") for i in dv.get("unknown", [])]
                + [(i, "private") for i in dv.get("private", [])]
                + sorted(((i, "known") for i in dv.get("known", [])), key=lambda t: t[0]["name"].lower()))
        off = [(i, "off") for i in dv.get("offline", [])]
        f = self.filter
        if f == "router":                      # 18/12: τα router σε δική τους καρτέλα, όχι μαζί με τις συσκευές
            return [t for t in rows if t[0].get("is_router")]
        if f == "unknown":
            return [t for t in rows if t[1] in ("new", "unknown")]
        if f in ("5G", "2.4G", "καλώδιο"):
            return [t for t in rows if t[0].get("band") == f]
        if f == "off":
            return off
        if f == "weak":                        # αδύναμο σήμα: από το χειρότερο προς το καλύτερο
            weak = [t for t in rows if (logic.device_signal(t[0].get("signal")) or {}).get("bars") == 1]
            return sorted(weak, key=lambda t: t[0].get("signal") or 0)
        if f == "traffic":                     # ποιος «τρώει» τη γραμμή τώρα, και πόσα GB έφαγε συνολικά
            now = lambda i: (i.get("down") or 0) + (i.get("up") or 0)            # noqa: E731
            tot = lambda i: (i.get("dl_gb") or 0) + (i.get("ul_gb") or 0)        # noqa: E731
            busy = [t for t in rows if now(t[0]) >= 0.01 or tot(t[0]) >= 0.01]
            return sorted(busy, key=lambda t: (-now(t[0]), -tot(t[0])))
        return [t for t in rows if not t[0].get("is_router")]

    def set_filter(self, key: str) -> None:
        self.filter, self.offset = key, 0
        self.render()

    def on_wheel(self, e) -> None:
        box = getattr(self, "list_box", None)
        if not box or not self.report:
            return
        x, y = e.x / self.S, e.y / self.S
        if box[0] <= x <= box[2] and box[1] - 40 <= y <= box[3] + 30:
            self.scroll(-3 if e.delta > 0 else 3)

    def scroll(self, n: int) -> None:
        if self.report:
            old, self.offset = self.offset, max(0, min(self.offset + n, self.max_offset))
            if self.offset != old:                 # στην άκρη της λίστας δεν ξανασχεδιάζει άδικα
                self.render()

    # ---------- κλικ και παράθυρα ----------
    def bind_item(self, target, seq, cb) -> None:
        """Όπως το tag_bind, αλλά θυμάται την εντολή για να τη σβήσει η επόμενη σχεδίαση."""
        self._cmds.append(self.c.tag_bind(target, seq, cb))

    def clickable(self, tag, cb, *items) -> None:
        for it in items:
            self.c.addtag_withtag(tag, it)
        self.bind_item(tag, "<Button-1>", lambda e: cb())
        self.bind_item(tag, "<Enter>", lambda e: self.c.config(cursor="hand2"))
        self.bind_item(tag, "<Leave>", lambda e: self.c.config(cursor=""))

    def save_ui(self, **kw) -> None:
        """Ρυθμίσεις οθόνης (π.χ. αυτόματος έλεγχος): κρατάμε τις υπόλοιπες, αλλάζουμε μόνο ό,τι δόθηκε."""
        cur = run.load_json(UI, {})
        cur.update(kw)
        run.save_json(UI, cur)

    def toggle_full(self) -> None:
        """Πλήρης οθόνη: ίδια διάταξη, απλώς μεγαλύτερη (όσο χωράει) και στο κέντρο."""
        if not self.full:
            self.win_geometry = self.w.geometry()
        self.full = not self.full
        self.w.attributes("-fullscreen", self.full)
        self.w.update_idletasks()
        if self.full:
            self.S = min(self.w.winfo_screenwidth() / self.W, self.w.winfo_screenheight() / self.H)
        else:
            self.S = self.S_win
            self.wall.place_forget()
            self.w.geometry(self.win_geometry)
        self._fonts.clear()
        self._bg_cache.clear()
        self.c.config(width=self.s(self.W), height=self.s(self.H))
        self.render()

    def info_window(self, title: str, sub: str):
        """Σκούρο παράθυρο πληροφοριών (ένα τη φορά)."""
        if self.popup is not None:
            try:
                self.popup.destroy()
            except tk.TclError:
                pass
        d = tk.Toplevel(self.w)
        self.popup = d
        d.title(title)
        d.configure(bg=PANEL, padx=self.s(24), pady=self.s(18))
        d.resizable(False, False)
        d.transient(self.w)
        if ICON.exists():
            try:
                d.iconbitmap(str(ICON))
            except tk.TclError:
                pass
        self.dark_titlebar(d)
        d.bind("<Escape>", lambda _e: d.destroy())
        tk.Label(d, text=title, bg=PANEL, fg=INK, font=self.f(22, "bold", HUD), anchor="w").pack(anchor="w")
        if sub:
            tk.Label(d, text=sub, bg=PANEL, fg=MUTED, font=self.f(12), justify="left", anchor="w").pack(anchor="w", pady=(self.s(2), self.s(8)))
        def place():
            if not d.winfo_exists():
                return
            d.update_idletasks()
            width, height = d.winfo_reqwidth(), d.winfo_reqheight()
            px = min(self.w.winfo_screenwidth() - width - 12, self.w.winfo_rootx() + (self.w.winfo_width() - width) // 2)
            py = min(self.w.winfo_screenheight() - height - 60, self.w.winfo_rooty() + (self.w.winfo_height() - height) // 2)
            d.geometry(f"+{max(0, px)}+{max(0, py)}")
        d.after_idle(place)
        return d

    def kv(self, d, rows) -> None:
        g = tk.Frame(d, bg=PANEL)
        g.pack(anchor="w", fill="x")
        for i, (k, v) in enumerate(rows):
            tk.Label(g, text=LABELS.get(k, k), bg=PANEL, fg=MUTED, font=self.f(13), anchor="w").grid(row=i, column=0, sticky="w", padx=(0, self.s(14)))
            tk.Label(g, text=v, bg=PANEL, fg=INK, font=self.f(13), anchor="w", justify="left").grid(row=i, column=1, sticky="w")

    def timeline(self, d, macs: set[str]) -> None:
        """Δύο λωρίδες παρουσίας: 24 ώρες (μισάωρα) και 7 μέρες (ανά 3 ώρες)."""
        W, now = 560, dt.datetime.now()
        c = tk.Canvas(d, width=self.s(W), height=self.s(132), bg=PANEL, highlightthickness=0)
        c.pack(anchor="w", pady=(self.s(12), 0))
        for row, (label, hours, slots, ticks) in enumerate((("24 ώρες", 24, 48, ("-24ω", "-12ω", "τώρα")),
                                                           ("7 μέρες", 168, 56, ("-7μ", "-3½μ", "τώρα")))):
            y0 = 4 + row * 64
            c.create_text(0, self.s(y0), text=label, fill=MUTED, font=self.f(10, "bold", HUD), anchor="nw")
            sl = logic.presence_slots(self.presence, macs, now, hours, slots)
            cw = (W - 2) / slots
            for i, v in enumerate(sl):
                fill = POS if v else (TRACK if v is False else BG)
                c.create_rectangle(self.s(1 + i * cw), self.s(y0 + 18), self.s(i * cw + cw), self.s(y0 + 36), fill=fill,
                                   outline="" if v is not None else TRACK)
            for j, t in enumerate(ticks):
                c.create_text(self.s(1 + (W - 2) * j / 2), self.s(y0 + 40), text=t, fill=FAINT, font=self.f(10, "normal", HUD),
                              anchor=("nw", "n", "ne")[j])
        tk.Label(d, text="Πράσινο: ήταν μέσα.   Γκρι: δεν ήταν.   Κενό: δεν έγινε έλεγχος.",
                 bg=PANEL, fg=FAINT, font=self.f(11)).pack(anchor="w")

    def device_popup(self, it: dict) -> None:
        if it.get("router_key"):
            node = next((n for n in self.report["nodes"] if n["key"] == it["router_key"]), None)
            if node:
                details.show_node(self, node)
                return
        mac = it.get("mac") or ""
        name = it.get("name") or ""
        people = run.load_json(run.CONFIG, {}).get("people", [])
        who = logic.person_of(name, people)
        d = self.info_window(name or "Άγνωστη συσκευή", "Ιστορικό συσκευής · η αλλαγή ονόματος ισχύει μόνο σε αυτό το PC")
        rows = [("MAC", mac + ("  · τοπική διεύθυνση, μπορεί να αλλάξει" if logic.is_private_mac(mac) else ""))]
        if it.get("ip"):
            via = " · ".join(v for v in (it.get("via_name") or "άγνωστος κόμβος", it.get("band"), it.get("via_source")) if v)
            rows += [("IP", it["ip"]), ("ΜΕΣΩ", via)]
        if it.get("signal"):
            rows.append(("ΣΗΜΑ", f"{it['signal']} στην κλίμακα του router · περίπου {round(int(it['signal']) / 2 - 100)} dBm (εκτίμηση)\n"
                                  "Κάτω από 56 αδύναμο · 56–79 μέτριο · 80+ δυνατό"))
        stats = observations.signal_stats(self.observations, mac, dt.datetime.now())
        if stats["n"]:
            if stats["n"] == 1:
                sample = f"1 μέτρηση · τιμή {stats['min']}"
            else:
                sample = f"Μετρήσεις {stats['n']} · εύρος {stats['min']}–{stats['max']} · αδύναμες {stats['weak']}"
            rows.append(("ΣΗΜΑ · 24 ΩΡΕΣ", sample))
        if stats["changes"]:
            names = {node["key"]: node["name"] for node in self.report["nodes"]}
            stamp, old, new = stats["switches"][0]
            rows.append(("ΑΛΛΑΓΕΣ · 24 ΩΡΕΣ", f"{stats['changes']} · τελευταία παρατήρηση {when(stamp)} · {names.get(old, old)} → {names.get(new, new)}"))
        if it.get("online_s"):
            rows.append(("ΣΥΝΔΕΔΕΜΕΝΗ", f"εδώ και {logic.duration(it['online_s'])}"))
        if it.get("first"):
            rows.append(("ΠΡΩΤΟΕΙΔΑ", when(it["first"])))
        if it.get("dl_gb") is not None:
            rows.append(("ΣΥΝΟΛΟ", f"↓ {it['dl_gb']:.2f} GB  ↑ {it.get('ul_gb') or 0:.2f} GB  (όσο το θυμάται το router)"))
        if who:
            rows.append(("ΑΤΟΜΟ", who))
        self.kv(d, rows)
        self.timeline(d, {mac})
        # όνομα: γράφεται στο config/known.json (μόνο στο PC, όχι στο router)
        f = tk.Frame(d, bg=PANEL)
        f.pack(anchor="w", fill="x", pady=(self.s(14), 0))
        tk.Label(f, text="Όνομα", bg=PANEL, fg=MUTED, font=self.f(11, "bold", HUD)).pack(side="left", padx=(0, self.s(10)))
        e = tk.Entry(f, width=30, font=self.f(13), relief="flat", bg=BG, fg=INK, insertbackground=LAMP,
                     highlightthickness=1, highlightbackground=MUTED, highlightcolor=LAMP)
        e.insert(0, name)
        e.pack(side="left", ipady=self.s(3))
        msg = tk.Label(d, text="π.χ. «Nikos iPhone»: αν ξεκινά με όνομα ατόμου, μπαίνει και στο ιστορικό του.", bg=PANEL, fg=FAINT, font=self.f(11))
        msg.pack(anchor="w", pady=(self.s(4), 0))

        def save(_=None):
            new = " ".join(e.get().split())
            if not new or not mac:
                return
            try:
                run.set_known_name(mac, new)
            except (OSError, ValueError):
                msg.config(text="Αποτυχία αποθήκευσης. Έλεγξε το known.json.", fg=NEG)
                return
            for kind in ("known", "unknown", "private", "offline"):
                for x in (self.report or {}).get("devices", {}).get(kind, []):
                    if x.get("mac") == mac:
                        x["name"] = new
            msg.config(text="✓ Αποθηκεύτηκε. Στον επόμενο έλεγχο θα φαίνεται ως γνωστή.", fg=POS)
            self.render()

        btn = dict(relief="flat", font=self.f(12, "bold", HUD), padx=self.s(12), pady=self.s(4), cursor="hand2")
        tk.Button(f, text="Αποθήκευση", command=save, bg=TRACK, fg=INK, activebackground=MUTED, activeforeground="#FFFFFF", **btn).pack(side="left", padx=(self.s(8), 0))
        e.bind("<Return>", save)
        if who:
            tk.Button(d, text=f"Όλες οι συσκευές: {who}", command=lambda: self.person_popup(who), bg=PANEL, fg=LAMP,
                      activebackground=BG, activeforeground=LAMP, **btn).pack(anchor="w", pady=(self.s(10), 0))

    def person_popup(self, who: str) -> None:
        devs = ((self.report or {}).get("devices", {}).get("people") or {}).get(who, [])
        on = [x for x in devs if x["on"]]
        partial = (self.report or {}).get("devices", {}).get("source") == "pc"
        suffix = " · μερικός έλεγχος" if partial else ""
        d = self.info_window(who, f"Εντοπίστηκαν {len(on)} από {len(devs)} καταχωρίσεις συσκευών και παλιών MAC{suffix}")
        self.kv(d, [("●" if x["on"] else "?" if partial else "○", f"{x['name']}   {x['mac']}" + ("  · τοπική MAC" if logic.is_private_mac(x["mac"]) else ""))
                    for x in devs] or [("—", "καμία συσκευή με αυτό το όνομα")])
        tk.Label(d, text="Μαζί, όλες οι συσκευές του (αν μία ήταν μέσα, μετράει):", bg=PANEL, fg=MUTED, font=self.f(12)).pack(anchor="w", pady=(self.s(12), 0))
        self.timeline(d, {x["mac"] for x in devs})

    def toggle_lang(self) -> None:
        lang = i18n.set_lang("el" if i18n.LANG == "en" else "en")
        self.save_ui(lang=lang)
        self.w.title("Δίκτυο")
        self.render()

    def toggle_auto(self) -> None:
        self.auto = not self.auto
        self.save_ui(auto=self.auto)
        self.status, self.status_ok = ("Αυτόματος έλεγχος: ΝΑΙ" if self.auto else "Αυτόματος έλεγχος: ΟΧΙ"), None
        self.render()

    def auto_tick(self) -> None:
        """Κοιτάει κάθε 30″: αν πέρασαν 10 λεπτά από τον τελευταίο έλεγχο και τίποτα άλλο δεν τρέχει, ξαναελέγχει."""
        due = time.monotonic() - self.last_done >= AUTO_MS / 1000
        if self.auto and due and not self.busy and not self.speed_phase and not self.dialog:
            self.start_check("Αυτόματος έλεγχος…")
        self.w.after(30_000, self.auto_tick)

    def open_router(self) -> None:
        """Ανοίγει τη σελίδα του router στον browser. Τη σύνδεση την κάνει ο χρήστης, όχι η εφαρμογή."""
        import webbrowser
        webbrowser.open("https://" + (run.read_config()["routers"][0].get("ip") or "192.168.31.1"))
        self.status, self.status_ok = "Άνοιξα τη σελίδα του router στον browser", None
        self.render()

    def copy_summary(self) -> None:
        """Σύνοψη για τηλέφωνο/μήνυμα στον πάροχο. Χωρίς κωδικούς, χωρίς MAC."""
        r = self.report
        if not r:
            return
        net, rt = r["internet"], r.get("router", {})
        lines = [f"Έλεγχος δικτύου {when(r['time'])}: {r['verdict']['text']}",
                 f"Ίντερνετ: {net['text']} · jitter {'—' if net.get('jitter') is None else net['jitter']} ms"
                 f" · απώλειες {'—' if net.get('loss') is None else net['loss']}%"]
        lines += [f"{n['name']}: {n['text']}" for n in r["nodes"]]
        if self.speed and self.speed.get("ok"):
            line = run.load_json(run.CONFIG, {}).get("line") or {}
            plan = f" (γραμμή {line['down_mbps']}/{line['up_mbps']})" if line.get("down_mbps") and line.get("up_mbps") else ""
            lines.append(f"Speedtest {when(self.speed['time'])}: ↓{self.speed['down']:.0f} / ↑{self.speed['up']:.0f} Mbps{plan}")
        if "uptime_days" in rt:
            lines.append(f"Router: {rt['uptime_days']} μέρες χωρίς διακοπή")
        self.w.clipboard_clear()
        self.w.clipboard_append("\n".join(i18n.tr(x) for x in lines))
        self.status, self.status_ok = "✓ Η σύνοψη αντιγράφηκε (Ctrl+V για επικόλληση)", True
        self.render()

    # ---------- speedtest ----------
    def start_speedtest(self) -> None:
        if self.busy or self.speed_phase:
            return
        self.speed_phase = "ping"
        self.status, self.status_ok = "Speedtest, περίπου 20 δευτερόλεπτα", None
        self.render()

        def work():
            try:
                self.speed = run.run_speedtest(lambda p: (setattr(self, "speed_phase", p), self.redraw()))
                ok = self.speed.get("ok")
                self.status, self.status_ok = (f"Speedtest {dt.datetime.now():%H:%M}", True) if ok else \
                    (f"Speedtest: {self.speed.get('reason') or 'δεν ολοκληρώθηκε'}", False)
            except Exception as e:
                self.status, self.status_ok = f"Το speedtest σταμάτησε: {type(e).__name__}", False
            self.speeds = run.speed_history()
            self.speed_phase = None
            self.redraw()
        threading.Thread(target=work, daemon=True).start()

    # ---------- κωδικός router ----------
    def has_password(self) -> bool:
        return run.SECRET.exists()

    def password_dialog(self) -> None:
        """Ένας κωδικός για όλα τα router (κύριο και κόμβοι mesh)."""
        if self.busy or self.dialog or self.speed_phase:
            return
        store = run.SECRET
        d = tk.Toplevel(self.w)
        self.dialog = d
        d.title("Κωδικός router")
        d.configure(bg=PANEL, padx=self.s(24), pady=self.s(20))
        d.resizable(False, False)
        d.transient(self.w)
        d.grab_set()
        if ICON.exists():
            try:
                d.iconbitmap(str(ICON))
            except tk.TclError:
                pass
        self.dark_titlebar(d)
        lab = lambda t, **k: tk.Label(d, text=t, bg=PANEL, fg=k.pop("fg", INK), font=self.f(k.pop("size", 13), k.pop("weight", "normal"), k.pop("family", TEXT)), justify="left", **k)  # noqa: E731
        lab("Κωδικός router, για όλα", size=16, weight="bold", family=HUD, fg=LAMP).pack(anchor="w")
        lab("Ένας κωδικός για το κύριο router και τους κόμβους mesh.\n"
            "Τον γράφεις μόνο εσύ. Φυλάγεται κρυπτογραφημένος από τα Windows\n"
            "και τον ξεκλειδώνει μόνο ο δικός σου λογαριασμός σε αυτό το PC.\n"
            "Η εφαρμογή μόνο διαβάζει από το router, δεν αλλάζει τίποτα.", fg=MUTED, size=12).pack(anchor="w", pady=(self.s(6), self.s(12)))
        e = tk.Entry(d, show="•", width=34, font=self.f(14), relief="flat", bg=BG, fg=INK, insertbackground=LAMP,
                     highlightthickness=1, highlightbackground=MUTED, highlightcolor=LAMP)
        e.pack(anchor="w", fill="x", ipady=self.s(4))
        e.focus_set()
        err = lab("", fg=NEG, size=12)
        err.pack(anchor="w")
        row = tk.Frame(d, bg=PANEL)
        row.pack(fill="x", pady=(self.s(16), 0))

        def done():
            self.dialog = None
            d.grab_release()
            d.destroy()

        def save(_=None):
            pw = e.get()
            e.delete(0, "end")
            if not pw:
                return
            try:
                secret.save(store, pw)
            except OSError:
                err.config(text="Δεν μπόρεσα να τον αποθηκεύσω. Δοκίμασε ξανά.")
                return
            finally:
                del pw
            done()
            self.start_check("Ο κωδικός αποθηκεύτηκε, ελέγχω ξανά…")

        def forget():
            secret.forget(store)
            done()
            self.status, self.status_ok = "Ο κωδικός router σβήστηκε", None
            self.render()

        btn = dict(relief="flat", font=self.f(13, "bold", HUD), padx=self.s(14), pady=self.s(6), cursor="hand2")
        tk.Button(row, text="Αποθήκευση", command=save, bg=TRACK, fg=INK, activebackground=MUTED, activeforeground="#FFFFFF", **btn).pack(side="right")
        tk.Button(row, text="Όχι τώρα", command=done, bg=PANEL, fg=MUTED, activebackground=BG, activeforeground=INK, **btn).pack(side="right", padx=(0, self.s(8)))
        if store.exists():
            tk.Button(row, text="Σβήσ' τον", command=forget, bg=PANEL, fg=NEG, activebackground=BG, activeforeground=NEG, **btn).pack(side="left")
        e.bind("<Return>", save)
        d.bind("<Escape>", lambda _e: done())
        d.protocol("WM_DELETE_WINDOW", done)
        try:
            ASKED.parent.mkdir(parents=True, exist_ok=True)
            ASKED.touch()
        except OSError:
            pass

    # ---------- ειδοποιήσεις στο κινητό (μέσω Home Assistant) ----------
    def notify_dialog(self) -> None:
        """Το κλειδί του Home Assistant το γράφει μόνο ο χρήστης. Φυλάγεται με DPAPI, όπως ο κωδικός του router."""
        if self.busy or self.dialog or self.speed_phase:
            return
        store = run.HA_TOKEN
        d = tk.Toplevel(self.w)
        self.dialog = d
        d.title("Ειδοποιήσεις στο κινητό")
        d.configure(bg=PANEL, padx=self.s(24), pady=self.s(20))
        d.resizable(False, False)
        d.transient(self.w)
        d.grab_set()
        if ICON.exists():
            try:
                d.iconbitmap(str(ICON))
            except tk.TclError:
                pass
        self.dark_titlebar(d)
        lab = lambda t, **k: tk.Label(d, text=t, bg=PANEL, fg=k.pop("fg", INK), font=self.f(k.pop("size", 13), k.pop("weight", "normal"), k.pop("family", TEXT)), justify="left", **k)  # noqa: E731
        lab("Ειδοποιήσεις στο κινητό", size=16, weight="bold", family=HUD, fg=LAMP).pack(anchor="w")
        lab("Όταν μπει άγνωστη συσκευή, έρχεται μήνυμα στο κινητό από την εφαρμογή Home Assistant.\n"
            "Μία φορά για κάθε συσκευή. Κάθε έλεγχος το κοιτάει (και ο αυτόματος, αν είναι ανοιχτός).\n\n"
            "Κλειδί: στο Home Assistant → το προφίλ σου (κάτω αριστερά) → Ασφάλεια →\n"
            "«Μακροχρόνια διακριτικά πρόσβασης» → Δημιουργία. Αντέγραψέ το εδώ.\n"
            "Φυλάγεται κρυπτογραφημένο από τα Windows. Στέλνεται μόνο στη διεύθυνση του Home Assistant από το known.json.", fg=MUTED, size=12).pack(anchor="w", pady=(self.s(6), self.s(12)))
        e = tk.Entry(d, show="•", width=44, font=self.f(14), relief="flat", bg=BG, fg=INK, insertbackground=LAMP,
                     highlightthickness=1, highlightbackground=MUTED, highlightcolor=LAMP)
        e.pack(anchor="w", fill="x", ipady=self.s(4))
        e.focus_set()
        info = lab("Υπάρχει ήδη κλειδί. Γράψε καινούριο μόνο αν θέλεις να το αλλάξεις." if store.exists() else "", fg=MUTED, size=12)
        info.pack(anchor="w", pady=(self.s(6), 0))
        phones = tk.Frame(d, bg=PANEL)
        phones.pack(anchor="w", fill="x")
        choice = tk.StringVar(d, value=run.read_config().get("ha_notify") or "")
        row = tk.Frame(d, bg=PANEL)
        row.pack(fill="x", pady=(self.s(16), 0))

        def done():
            self.dialog = None
            d.grab_release()
            d.destroy()

        def say(text, ok=None):
            info.config(text=text, fg=POS if ok else NEG if ok is False else MUTED)
            d.update_idletasks()

        def host_or_none():
            return notify.safe_host(self.report or {}, run.read_config())

        def save_and_test(_=None):
            tok = e.get().strip()
            e.delete(0, "end")
            if tok and not tok.isascii():
                say("Αυτό δεν μοιάζει με κλειδί του Home Assistant (έχει ελληνικά ή σύμβολα). Αντέγραψέ το ξανά.", False)
                return
            if tok:
                try:
                    secret.save(store, tok)
                except OSError:
                    say("Δεν μπόρεσα να το αποθηκεύσω. Δοκίμασε ξανά.", False)
                    return
                finally:
                    tok = None
            if not store.exists():
                say("Γράψε πρώτα το κλειδί.", False)
                return
            host = host_or_none()
            if not host:
                say("Στον τελευταίο έλεγχο δεν βεβαιώθηκε ότι το Home Assistant είναι στη θέση του. Κάνε «Έλεγχος τώρα» και ξαναδοκίμασε.", False)
                return
            token = secret.load(store)
            try:
                say("Ρωτάω το Home Assistant…")
                found = notify.phone_services(host, token)
                if not found:
                    say("Δεν βρέθηκε κινητό με την εφαρμογή Home Assistant (Companion).", False)
                    return
                if choice.get() not in found:
                    if len(found) > 1:                     # πολλά κινητά: διάλεξε εσύ ποιο
                        for w in phones.winfo_children():
                            w.destroy()
                        tk.Label(phones, text="Σε ποιο κινητό;", bg=PANEL, fg=INK, font=self.f(12, "bold")).pack(anchor="w", pady=(self.s(8), 0))
                        for s in found:
                            tk.Radiobutton(phones, text=s.replace("mobile_app_", ""), value=s, variable=choice, bg=PANEL, fg=INK,
                                           selectcolor=BG, activebackground=PANEL, activeforeground=INK, font=self.f(12)).pack(anchor="w")
                        say("Διάλεξε κινητό και πάτα ξανά «Δοκιμή».")
                        return
                    choice.set(found[0])
                notify.send(host, token, choice.get(), "Δοκιμή: οι ειδοποιήσεις του «Δίκτυο» δουλεύουν.", "Δίκτυο")
            except notify.NotifyError as err:
                say(f"Δεν πέτυχε: {err}.", False)
                return
            finally:
                token = None
            cfg = run.read_config()
            cfg["ha_notify"] = choice.get()
            run.save_json(run.CONFIG, cfg)
            say(f"✓ Στάλθηκε δοκιμή στο {choice.get().replace('mobile_app_', '')}. Αν ήρθε, είσαι έτοιμος.", True)

        def forget():
            secret.forget(store)
            cfg = run.read_config()
            cfg.pop("ha_notify", None)
            run.save_json(run.CONFIG, cfg)
            done()
            self.status, self.status_ok = "Οι ειδοποιήσεις στο κινητό σταμάτησαν", None
            self.render()

        btn = dict(relief="flat", font=self.f(13, "bold", HUD), padx=self.s(14), pady=self.s(6), cursor="hand2")
        tk.Button(row, text="Αποθήκευση και δοκιμή", command=save_and_test, bg=TRACK, fg=INK, activebackground=MUTED, activeforeground="#FFFFFF", **btn).pack(side="right")
        tk.Button(row, text="Κλείσιμο", command=done, bg=PANEL, fg=MUTED, activebackground=BG, activeforeground=INK, **btn).pack(side="right", padx=(0, self.s(8)))
        if store.exists():
            tk.Button(row, text="Σταμάτησέ τες", command=forget, bg=PANEL, fg=NEG, activebackground=BG, activeforeground=NEG, **btn).pack(side="left")
        e.bind("<Return>", save_and_test)
        d.bind("<Escape>", lambda _e: done())
        d.protocol("WM_DELETE_WINDOW", done)

    # ---------- δουλειά στο παρασκήνιο ----------
    def close(self) -> None:
        if self.busy or self.speed_phase:
            self.closing = True
            self.status, self.status_ok = "Περίμενε, κλείνει μόλις τελειώσει", None
            self.render()
            return
        self.w.destroy()

    def redraw(self) -> None:
        """Από νήμα στο παρασκήνιο: μόνο σημαία. Τη σχεδίαση την κάνει το κύριο νήμα στο animate (το Tk δεν είναι thread-safe)."""
        self._dirty = True

    def finish_draw(self):
        if self.closing and not self.busy and not self.speed_phase:
            self.w.after_idle(self.w.destroy)
        else:
            self.render()

    def animate(self) -> None:
        """Το φως προχωράει όσο ελέγχει. Εδώ (κύριο νήμα) γίνονται και ό,τι ζήτησαν τα νήματα του παρασκηνίου."""
        if self._dirty:
            self._dirty = False
            self.finish_draw()
            if self.closing and not self.busy and not self.speed_phase:
                return
        if self._ask_pw:
            self._ask_pw = False
            self.w.after(400, self.password_dialog)
        if self.busy or self.speed_phase:
            self.spin = (self.spin + (1.2 if self.busy else 2.5)) % 100
            self.draw_pulse()                      # μόνο το φως, όχι όλη η οθόνη (να μην «κολλάει»)
        self.w.after(40, self.animate)

    def on_step(self, key, state, text="") -> None:
        self.steps[key] = "run" if state == "run" else (state, text)
        self.redraw()

    def work(self) -> None:
        try:
            pw = secret.load(run.SECRET) if self.has_password() else None
            report = run.check(pw, self.on_step)      # ένας κωδικός για όλα τα router
            pw = None
            if report["router"]["status"] == "badpass":
                secret.forget(run.SECRET)          # όχι ξανά και ξανά λάθος κωδικός: το router μπορεί να κλειδώσει
            self.report = report
            self.failed = False
            ok = report["verdict"]["state"] != logic.BAD
            self.status, self.status_ok = f"Τελευταίος έλεγχος {dt.datetime.now():%H:%M}", ok
            if report.get("observation_error"):
                self.status, self.status_ok = "Αποτυχία αποθήκευσης σήματος", False
            try:
                problem = run.notify_new(report)       # νέα άγνωστη συσκευή → μήνυμα στο κινητό (μία φορά)
            except Exception as e:
                problem = f"Ειδοποίηση: σφάλμα {type(e).__name__}"
            if problem:
                self.status, self.status_ok = problem, False
        except Exception as e:                     # ποτέ μαύρο παράθυρο: δείξε τι έγινε
            self.failed = True
            self.status, self.status_ok = f"Ο έλεγχος σταμάτησε: {type(e).__name__}", False
            for k, v in self.steps.items():
                if v == "run":
                    self.steps[k] = (logic.BAD, "σφάλμα")
        self.speeds = run.speed_history()
        self.presence, self.week = run.presence_tail(), run.history_tail(None)
        self.observations = self.read_observations()
        self.last_done = time.monotonic()
        self.busy = False
        self.redraw()
        if not self.closing and not self.has_password() and not ASKED.exists():
            self._ask_pw = True

    def start_check(self, status: str) -> None:
        self.busy = True
        self.steps = {k: None for k, _ in STEPS}
        self.status, self.status_ok = status, None
        self.render()
        threading.Thread(target=self.work, daemon=True).start()

    def start(self) -> None:
        last = f"Τελευταίος έλεγχος {when(self.report['time'])}. " if self.report else ""
        self.w.after(50, lambda: self.start_check(last + "Ελέγχω…"))
        self.w.after(120, self.animate)
        self.w.after(30_000, self.auto_tick)
        self.w.mainloop()


def main() -> int:
    if not take_lock():
        try:
            i18n.set_lang(run.load_json(UI, {}).get("lang") or "en")
            ctypes.windll.user32.MessageBoxW(0, i18n.tr("Το «Δίκτυο» είναι ήδη ανοιχτό."), i18n.tr("Δίκτυο"), 0x40)
        except Exception:
            pass
        return 0
    try:
        Dash().start()
    finally:
        drop_lock()
    return 0


if __name__ == "__main__":
    sys.exit(main())
