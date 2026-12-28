"""Language / Γλώσσα: Greek (original) and English.

The program logic keeps producing Greek text (tests and saved data stay unchanged). Right before any text reaches
the screen, `tr()` translates it: exact phrases first, then patterns with numbers/names, then piece by piece.
`install_tk_hook()` makes every Tk text (labels, buttons, menus, canvas text, window titles, lists) pass through `tr()`.
Missing translations simply stay in Greek; `MISSES` collects them (used by the tests)."""
from __future__ import annotations

import ctypes
import functools
import re

LANG = "el"
MISSES: set[str] = set()
_GR = re.compile(r"[Α-Ωα-ωάέήίόύώϊϋΐΰΆΈΉΊΌΎΏ]")


def system_lang() -> str:
    """Greek Windows → Greek, everything else → English."""
    try:
        return "el" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x08 else "en"
    except Exception:
        return "en"


def set_lang(lang: str | None) -> str:
    global LANG
    LANG = lang if lang in ("el", "en") else system_lang()
    _tr.cache_clear()
    return LANG


EN = {
    # --- app, buttons, menu ---
    "Δίκτυο": "Mesh Monitor",
    "Έλεγχος τώρα": "Check now",
    "Ελέγχω…": "Checking…",
    "Ξεκινάω…": "Starting…",
    "Ξεκινάω τον έλεγχο": "Starting the check",
    "Πρώτος έλεγχος, περίμενε λίγο…": "First check, please wait…",
    "Ελέγχω το σπίτι…": "Checking the house…",
    "Ο έλεγχος δεν ολοκληρώθηκε": "The check did not finish",
    "Πάτα «Έλεγχος τώρα» για νέα προσπάθεια": "Press “Check now” to try again",
    "Δεν υπάρχουν στοιχεία ακόμα": "No data yet",
    "Αυτόματος έλεγχος κάθε 10 λεπτά": "Automatic check every 10 minutes",
    "Πλήρης οθόνη": "Full screen",
    "Σελίδα του router στον browser": "Router page in the browser",
    "Αντιγραφή σύνοψης": "Copy summary",
    "Κωδικός router": "Router password",
    "Ειδοποιήσεις στο κινητό": "Phone notifications",
    "Κλείσιμο": "Close",
    "Ελέγχω μόνος μου κάθε 10 λεπτά": "Checking by myself every 10 minutes",
    "Ο αυτόματος έλεγχος είναι κλειστός": "Automatic check is off",
    "Αυτόματος έλεγχος: ΝΑΙ": "Automatic check: ON",
    "Αυτόματος έλεγχος: ΟΧΙ": "Automatic check: OFF",
    "Αυτόματος έλεγχος…": "Automatic check…",
    "Άνοιξα τη σελίδα του router στον browser": "Opened the router page in the browser",
    "✓ Η σύνοψη αντιγράφηκε (Ctrl+V για επικόλληση)": "✓ Summary copied (Ctrl+V to paste)",
    "Speedtest, περίπου 20 δευτερόλεπτα": "Speedtest, about 20 seconds",
    "Περίμενε, κλείνει μόλις τελειώσει": "Wait, closing as soon as it finishes",
    "Αποτυχία αποθήκευσης σήματος": "Could not save signal data",
    "σφάλμα": "error",
    "Το «Δίκτυο» είναι ήδη ανοιχτό.": "Mesh Monitor is already open.",
    # --- path / steps ---
    "ίντερνετ": "internet",
    "Ίντερνετ": "Internet",
    "συσκευές": "devices",
    "στοιχεία από το router": "router data",
    "δεν το δείχνει το κύριο router": "not shown by the main router",
    "κακό σήμα": "bad signal",
    ", ελλιπή στοιχεία": ", incomplete data",
    "1 συσκευή": "1 device",
    "καμία συσκευή": "no devices",
    "Απόκριση": "Response",
    "Διακύμανση": "Jitter",
    "Κατάσταση": "Status",
    "Απώλειες": "Loss",
    "7 ημέρες": "7 days",
    "Χωρίς στοιχεία": "No data",
    "Σύνδεση": "Connection",
    # --- devices panel ---
    "Συσκευές": "Devices",
    "Μέσα": "Inside",
    "Άγνωστες": "Unknown",
    "Αδύναμο σήμα": "Weak signal",
    "Εκτός": "Offline",
    "Αβέβαιες": "Uncertain",
    "Αναζήτηση": "Search",
    "Όνομα": "Name",
    "Μέσα εδώ και": "Inside for",
    "Άγνωστη συσκευή": "Unknown device",
    "Κινητό ή tablet": "Phone or tablet",
    "δεν είναι συνδεδεμένη": "not connected",
    "δεν τη βρήκα σε αυτόν τον έλεγχο": "not found in this check",
    "Καμία άγνωστη. Όλες οι συσκευές έχουν όνομα.": "No unknown devices. All devices have a name.",
    "Καμία συσκευή εδώ.": "No devices here.",
    "Καμία. Όλες πιάνουν καλά.": "None. All have good signal.",
    "καλώδιο": "wired",
    "επισκέπτες": "guest",
    # --- right column ---
    "Ταχύτητα": "Speed",
    "μετράω ανέβασμα…": "measuring upload…",
    "μετράω απόκριση…": "measuring latency…",
    "μετράω κατέβασμα…": "measuring download…",
    "ανέβασμα": "upload",
    "κατέβασμα": "download",
    "Πάτα «Speedtest» για την πρώτη μέτρηση": "Press “Speedtest” for the first measurement",
    "Καλώδιο PC": "PC cable",
    "Ποιος είναι μέσα": "Who is home",
    "Χωρίς τον κωδικό του router βλέπω λιγότερα. Βάλ' τον από το «•••».":
        "Without the router password I see less. Add it from the “•••” menu.",
    "Το router δεν δέχτηκε τον κωδικό και τον έσβησα. Βάλ' τον ξανά από το «•••».":
        "The router rejected the password, so I deleted it. Enter it again from the “•••” menu.",
    "Το router έδειξε άλλο πιστοποιητικό, γι' αυτό δεν έστειλα κωδικό.":
        "The router showed a different certificate, so I did not send the password.",
    "Το router δεν απάντησε στη σύνδεση.": "The router did not answer the login.",
    # --- device / router / internet windows ---
    "Ανάγνωση": "Read",
    "Σήμα mesh": "Mesh signal",
    "Συνδέεται σε": "Connects to",
    "Mesh, 24 ώρες": "Mesh, 24 hours",
    "Router, 24 ώρες": "Router, 24 hours",
    "Λειτουργία": "Uptime",
    "Αλλαγές, 24 ώρες": "Changes, 24 hours",
    "Σήμα": "Signal",
    "Σήμα, 24 ώρες": "Signal, 24 hours",
    "Άτομο": "Person",
    "Πρώτη φορά": "First seen",
    "Συνδεδεμένη": "Connected",
    "Σύνολο": "Total",
    "ποτέ": "never",
    "τώρα": "now",
    "24 ώρες": "24 hours",
    "7 μέρες": "7 days",
    "-12ω": "-12h", "-24ω": "-24h", "-3½μ": "-3½d", "-7μ": "-7d",
    "Πράσινο: ήταν μέσα.   Γκρι: δεν ήταν.   Κενό: δεν έγινε έλεγχος.":
        "Green: was inside.   Grey: was not.   Empty: no check.",
    "Ιστορικό συσκευής · η αλλαγή ονόματος ισχύει μόνο σε αυτό το PC":
        "Device history · renaming only applies on this PC",
    "τοπική διεύθυνση, μπορεί να αλλάξει": "local address, may change",
    "άγνωστος κόμβος": "unknown node",
    "π.χ. «Nikos iPhone»: αν ξεκινά με όνομα ατόμου, μπαίνει και στο ιστορικό του.":
        "e.g. “Nikos iPhone”: if it starts with a person's name, it also counts for that person.",
    "Αποτυχία αποθήκευσης. Έλεγξε το known.json.": "Could not save. Check known.json.",
    "✓ Αποθηκεύτηκε. Στον επόμενο έλεγχο θα φαίνεται ως γνωστή.":
        "✓ Saved. It will show as known from the next check.",
    "Αποθήκευση": "Save",
    "μερικός έλεγχος": "partial check",
    "τοπική MAC": "local MAC",
    "καμία συσκευή με αυτό το όνομα": "no device with this name",
    "Μαζί, όλες οι συσκευές του (αν μία ήταν μέσα, μετράει):": "All their devices together (one inside is enough):",
    "Επιτυχής ανάγνωση": "Read OK",
    "Μερική ανάγνωση": "Partial read",
    "λείπουν ορισμένα στοιχεία": "some data missing",
    "Αποτυχία ανάγνωσης στοιχείων": "Could not read data",
    "Άλλαξε το πιστοποιητικό": "The certificate changed",
    "διακόπηκε η ανάγνωση": "reading stopped",
    "Το router δεν δέχτηκε τον κωδικό": "The router rejected the password",
    "Δεν χρησιμοποιήθηκε κωδικός": "No password used",
    "Δεν έγινε ανάγνωση": "Not read",
    "χωρίς διεύθυνση ή απόκριση": "no address or response",
    "Χωρίς μέτρηση": "No measurement",
    "1 ημέρα": "1 day",
    "λιγότερο από μία ημέρα": "less than a day",
    "Χωρίς μετρήσεις σήματος": "No signal readings",
    "Χωρίς καταγραφές": "No records",
    "Δεν εντοπίστηκαν συσκευές που να αντιστοιχούν σε αυτόν τον κόμβο.": "No devices found for this node.",
    "Κλικ σε συσκευή για λεπτομέρειες": "Click a device for details",
    "Συσκευή": "Device",
    "αδύναμο": "weak",
    "Στην κλίμακα του router, μεγαλύτερη τιμή σημαίνει καλύτερο σήμα. Η παύλα σημαίνει «χωρίς μέτρηση».":
        "On the router's scale, a higher value means a better signal. A dash means “no measurement”.",
    "Κόμβος mesh": "Mesh node",
    "Κύριο router": "Main router",
    "Απαντά": "Answers",
    "Δεν απαντά": "Not answering",
    "Θέλει προσοχή": "Needs attention",
    "Αβέβαιη κατάσταση": "Uncertain",
    "Χωρίς ένδειξη": "No reading",
    "Αναζήτηση συσκευής": "Find device",
    "Όνομα, IP, MAC, ζώνη Wi-Fi ή κόμβος · κλικ ή Enter για στοιχεία":
        "Name, IP, MAC, Wi-Fi band or node · click or Enter for details",
    "αβέβαιο": "uncertain",
    "εκτός": "offline",
    # --- password / notifications dialogs ---
    "Κωδικός router, για όλα": "Router password, for all of them",
    "Ένας κωδικός για το κύριο router και τους κόμβους mesh.\nΤον γράφεις μόνο εσύ. Φυλάγεται κρυπτογραφημένος από τα Windows\n"
    "και τον ξεκλειδώνει μόνο ο δικός σου λογαριασμός σε αυτό το PC.\nΗ εφαρμογή μόνο διαβάζει από το router, δεν αλλάζει τίποτα.":
        "One password for the main router and the mesh nodes.\nOnly you type it. Windows keeps it encrypted\n"
        "and only your own account on this PC can unlock it.\nThe app only reads from the router, it changes nothing.",
    "Δεν μπόρεσα να τον αποθηκεύσω. Δοκίμασε ξανά.": "Could not save it. Try again.",
    "Ο κωδικός αποθηκεύτηκε, ελέγχω ξανά…": "Password saved, checking again…",
    "Ο κωδικός router σβήστηκε": "Router password deleted",
    "Όχι τώρα": "Not now",
    "Σβήσ' τον": "Delete it",
    "Υπάρχει ήδη κλειδί. Γράψε καινούριο μόνο αν θέλεις να το αλλάξεις.":
        "A token is already saved. Enter a new one only if you want to replace it.",
    "Αυτό δεν μοιάζει με κλειδί του Home Assistant (έχει ελληνικά ή σύμβολα). Αντέγραψέ το ξανά.":
        "That does not look like a Home Assistant token (it has non-Latin characters or symbols). Copy it again.",
    "Δεν μπόρεσα να το αποθηκεύσω. Δοκίμασε ξανά.": "Could not save it. Try again.",
    "Γράψε πρώτα το κλειδί.": "Enter the token first.",
    "Στον τελευταίο έλεγχο δεν βεβαιώθηκε ότι το Home Assistant είναι στη θέση του. Κάνε «Έλεγχος τώρα» και ξαναδοκίμασε.":
        "The last check could not confirm that Home Assistant is where it should be. Press “Check now” and try again.",
    "Ρωτάω το Home Assistant…": "Asking Home Assistant…",
    "Δεν βρέθηκε κινητό με την εφαρμογή Home Assistant (Companion).": "No phone with the Home Assistant (Companion) app was found.",
    "Σε ποιο κινητό;": "Which phone?",
    "Διάλεξε κινητό και πάτα ξανά «Δοκιμή».": "Pick a phone and press “Test” again.",
    "Δοκιμή: οι ειδοποιήσεις του «Δίκτυο» δουλεύουν.": "Test: Mesh Monitor notifications work.",
    "Οι ειδοποιήσεις στο κινητό σταμάτησαν": "Phone notifications stopped",
    "Αποθήκευση και δοκιμή": "Save and test",
    "Σταμάτησέ τες": "Stop them",
    "Όταν μπει άγνωστη συσκευή, έρχεται μήνυμα στο κινητό από την εφαρμογή Home Assistant.\n"
    "Μία φορά για κάθε συσκευή. Κάθε έλεγχος το κοιτάει (και ο αυτόματος, αν είναι ανοιχτός).\n\n"
    "Κλειδί: στο Home Assistant → το προφίλ σου (κάτω αριστερά) → Ασφάλεια →\n"
    "«Μακροχρόνια διακριτικά πρόσβασης» → Δημιουργία. Αντέγραψέ το εδώ.\n"
    "Φυλάγεται κρυπτογραφημένο από τα Windows. Στέλνεται μόνο στη διεύθυνση του Home Assistant από το known.json.":
        "When an unknown device joins, your phone gets a message from the Home Assistant app.\n"
        "Once per device. Every check looks for it (also the automatic one, if it is on).\n\n"
        "Token: in Home Assistant → your profile (bottom left) → Security →\n"
        "“Long-lived access tokens” → Create token. Paste it here.\n"
        "Windows keeps it encrypted. It is only sent to the Home Assistant address in known.json.",
    # --- verdicts and states (logic.py / run.py) ---
    "Όλα καλά στο σπίτι": "All good at home",
    "Το δίκτυο απαντά": "The network answers",
    "το router το βλέπει, αλλά δεν το βρήκα": "the router sees it, but I could not find it",
    "δεν βρέθηκε στο δίκτυο": "not found on the network",
    "δεν απαντά στο ping, αλλά είναι συνδεδεμένο": "does not answer ping, but is connected",
    "δεν απαντά": "not answering",
    "οι εξωτερικές διευθύνσεις IP απαντούν, αλλά ο έλεγχος DNS απέτυχε": "external IPs answer, but the DNS check failed",
    "το DNS του router δεν απαντά": "the router's DNS does not answer",
    "εξαρτάται από το κύριο router": "depends on the main router",
    "DNS OK, χωρίς απάντηση ping": "DNS OK, no ping reply",
    "οι έλεγχοι ping και DNS απέτυχαν": "ping and DNS checks failed",
    "άλλο router": "another router",
    "χωρίς στοιχεία κόμβου": "no node data",
    "δηλωμένο καλώδιο": "declared wired",
    "αναφορά κύριου router": "main router report",
    "λίστα Wi-Fi του κόμβου": "node Wi-Fi list",
    "εκτίμηση από τη λίστα του router": "estimate from the router list",
    "αναφορά από πολλούς κόμβους": "reported by several nodes",
    "ασυμφωνία σήματος": "signal mismatch",
    "λείπει από το δίκτυο (πρέπει να είναι πάντα ανοιχτό)": "missing from the network (should always be on)",
    "δεν είναι συνδεδεμένο τώρα (ή είναι κλειστό)": "not connected now (or switched off)",
    "συνδεδεμένο": "connected",
    "σύνδεση mesh: πρόβλημα": "mesh link: problem",
    "σύνδεση mesh: βαθμός 1/2": "mesh link: grade 1/2",
    "σύνδεση mesh: καλή (2/2)": "mesh link: good (2/2)",
    "χωρίς μέτρηση mesh": "no mesh reading",
    "Το κύριο router δεν απαντά": "The main router does not answer",
    "Οι εξωτερικές IP απαντούν. Απέτυχε η αναζήτηση ονόματος.": "External IPs answer. Name lookup failed.",
    "Πρόβλημα DNS": "DNS problem",
    "Το DNS του router δεν απαντά": "The router's DNS does not answer",
    "Το ίντερνετ υπάρχει, αλλά μπορεί να μην ανοίγουν σελίδες": "Internet is up, but pages may not open",
    "Απέτυχε ο έλεγχος ίντερνετ": "The internet check failed",
    "Όσα είναι μετά στην αλυσίδα εξαρτώνται από αυτό": "Everything after it in the chain depends on it",
    "Αβέβαιη σύνδεση στο ίντερνετ": "Uncertain internet connection",
    "Όλα δουλεύουν · ένα πράγμα θέλει ματιά": "Everything works · one thing needs a look",
    "θέμα ζεύξης": "link issue",
    "Πρόβλημα στη σύνδεση mesh": "Mesh link problem",
    "Έλεγξε το Home Assistant": "Check Home Assistant",
    "Η υπηρεσία δεν απαντά": "The service does not answer",
    "Δες τη λίστα «Συσκευές» στο κέντρο": "See the “Devices” list",
    "Νέα άγνωστη συσκευή": "New unknown device",
    "Όλα δουλεύουν, με μια μικρή καθυστέρηση": "Everything works, with a small delay",
    "Εμφανίζονται μόνο όσες εντόπισε το PC.": "Only the ones this PC found are shown.",
    "Μερικός έλεγχος συσκευών": "Partial device check",
    "δεν έχει οριστεί διεύθυνση (known.json → home_assistant)": "no address set (known.json → home_assistant)",
    "το μηχάνημα απαντά, το Home Assistant όχι": "the machine answers, Home Assistant does not",
    "δεν εντοπίστηκε στον μερικό έλεγχο": "not found in the partial check",
    "δεν απαντά · το Mini PC δεν φαίνεται (κλειστό;)": "not answering · its host PC is not visible (off?)",
    "δεν απαντά · δεν φαίνεται η εικονική μηχανή (VirtualBox;)": "not answering · the virtual machine is not visible (VirtualBox?)",
    "άλλαξε πιστοποιητικό": "certificate changed",
    "δεν απάντησε": "did not answer",
    "λάθος κωδικός": "wrong password",
    # --- notifications / router / speed errors ---
    "Δίκτυο: νέα συσκευή": "Mesh Monitor: new device",
    "χωρίς όνομα": "no name",
    "το Home Assistant δεν δέχτηκε το κλειδί": "Home Assistant rejected the token",
    "το Home Assistant δεν απάντησε": "Home Assistant did not answer",
    "άγνωστη υπηρεσία ειδοποίησης": "unknown notification service",
    "Ειδοποίηση: δεν βεβαιώθηκε ότι η διεύθυνση του Home Assistant είναι το δικό σου, δεν έστειλα":
        "Notification: could not confirm the Home Assistant address is yours, not sent",
    "Ειδοποίηση: δεν διαβάστηκε το κλειδί του Home Assistant": "Notification: could not read the Home Assistant token",
    "Το known.json δεν διαβάζεται ή λείπουν βασικά στοιχεία.": "known.json cannot be read or is missing basic data.",
    "δεν αναγνώρισα τη σελίδα σύνδεσης του router": "did not recognise the router's login page",
    "το router δεν έδωσε πιστοποιητικό": "the router gave no certificate",
    "δεν μπόρεσα να διαβάσω το αποτύπωμα του router": "could not read the router fingerprint",
    "το πιστοποιητικό του router άλλαξε: δεν έστειλα τον κωδικό": "the router certificate changed: password not sent",
    "το router απάντησε κάτι που δεν καταλαβαίνω": "the router answered something I do not understand",
    "δεν έχει γίνει σύνδεση": "not logged in",
    "DPAPI απέτυχε": "DPAPI failed",
    "χωρίς ίντερνετ": "no internet",
    "το Cloudflare ζήτησε να περιμένουμε λίγα λεπτά": "Cloudflare asked us to wait a few minutes",
    "δεν ολοκληρώθηκε": "did not finish",
    "σήμερα": "today",
    "χθες": "yesterday",
}

MONTHS = dict(zip(["Ιαν", "Φεβ", "Μαρ", "Απρ", "Μαΐ", "Ιουν", "Ιουλ", "Αυγ", "Σεπ", "Οκτ", "Νοε", "Δεκ"],
                  ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]))

# (Greek pattern, English template). Groups are translated too (they may hold Greek words); names stay as they are.
PATTERNS = [(re.compile(p, re.S), e) for p, e in [
    (r"σήμερα (\d\d:\d\d)", "today {0}"),
    (r"χθες (\d\d:\d\d)", "yesterday {0}"),
    (r"(\d+) (Ιαν|Φεβ|Μαρ|Απρ|Μαΐ|Ιουν|Ιουλ|Αυγ|Σεπ|Οκτ|Νοε|Δεκ) (\d\d:\d\d)", "{0} {1} {2}"),
    (r"(\d+) μέρ\. (\d+) ώρ\.", "{0}d {1}h"),
    (r"(\d+) ώρ\. (\d+) λεπ\.", "{0}h {1}m"),
    (r"(\d+) λεπ\.", "{0} min"),
    (r"(\d+) συσκευές", "{0} devices"),
    (r"(\d+)/(\d+) απαντήσεις", "{0}/{1} replies"),
    (r"μέσος χρόνος (.+)", "average {0}"),
    (r"από τις ρυθμίσεις του χάρτη", "from the mesh settings"),
    (r"εκτίμηση από τη σειρά στον χάρτη", "estimated from the map order"),
    (r"από τον τελευταίο έλεγχο mesh", "from the last mesh check"),
    (r"(?:έκανε )?επανεκκίνηση πριν από (\d+) λεπτά", "restarted {0} minutes ago"),
    (r"έκανε επανεκκίνηση πριν από (\d+) ώρα", "restarted {0} hour ago"),
    (r"έκανε επανεκκίνηση πριν από (\d+) ώρες", "restarted {0} hours ago"),
    (r"([\d.,]+) ημέρες", "{0} days"),
    (r"Μετρήσεις (\d+) · αδύναμο ή προβληματικό σήμα (\d+) · χωρίς ένδειξη (\d+)", "Readings {0} · weak or bad {1} · no reading {2}"),
    (r"Έλεγχοι με κόκκινη ένδειξη (\d+)", "Checks in red: {0}"),
    (r"Συσκευές εδώ: (\d+)", "Devices here: {0}"),
    (r"Έλεγχος δικτύου (.+?): (.+)", "Network check {0}: {1}"),
    (r"Έλεγχος (.+)", "Check {0}"),
    (r"\. Από κάτω είναι ο προηγούμενος, (.+)", ". Below is the previous one, {0}"),
    (r"(.+)\. Από κάτω είναι ο προηγούμενος, (.+)", "{0}. Below is the previous one, {1}"),
    (r"Βλέπεις τα προηγούμενα στοιχεία, (.+)\. Πάτα «Έλεγχος τώρα» για νέα προσπάθεια",
     "You are seeing the previous data, {0}. Press “Check now” to try again"),
    (r"Κοιτάω: (.+)", "Looking at: {0}"),
    (r"πιάνει από (.+)", "connects via {0}"),
    (r"↓ (\S+)   ↑ (\S+) Mbps τώρα", "↓ {0}   ↑ {1} Mbps now"),
    (r"([\d.]+)% χωρίς διακοπή, σε (\d+) ελέγχους", "{0}% without outage, over {1} checks"),
    (r"(\d+) μέρες χωρίς αποσύνδεση", "{0} days without disconnection"),
    (r"από (\S+) Mbps", "of {0} Mbps"),
    (r"η γραμμή σου, (.+)", "your line, {0}"),
    (r"(.+) στην κλίμακα του router · περίπου (-?\d+) dBm \(εκτίμηση\)\nΚάτω από 56 αδύναμο · 56–79 μέτριο · 80\+ δυνατό",
     "{0} on the router's scale · about {1} dBm (estimate)\nBelow 56 weak · 56–79 fair · 80+ strong"),
    (r"1 μέτρηση · τιμή (.+)", "1 reading · value {0}"),
    (r"Μετρήσεις (\d+) · εύρος (\S+)–(\S+) · αδύναμες (\d+)", "Readings {0} · range {1}–{2} · weak {3}"),
    (r"(\d+) · τελευταία παρατήρηση (.+?) · (.+) → (.+)", "{0} · last seen {1} · {2} → {3}"),
    (r"εδώ και (.+)", "for {0}"),
    (r"↓ (\S+) GB  ↑ (\S+) GB  \(όσο το θυμάται το router\)", "↓ {0} GB  ↑ {1} GB  (as far as the router remembers)"),
    (r"Όλες οι συσκευές: (.+)", "All devices: {0}"),
    (r"Εντοπίστηκαν (\d+) από (\d+) καταχωρίσεις συσκευών και παλιών MAC( · μερικός έλεγχος)?",
     "Found {0} of {1} device and old-MAC entries{2}"),
    (r"Ίντερνετ: (.+) · jitter (.+) ms · απώλειες (.+)%", "Internet: {0} · jitter {1} ms · loss {2}%"),
    (r"Speedtest (.+?): ↓(\d+) / ↑(\d+) Mbps \(γραμμή (\d+)/(\d+)\)", "Speedtest {0}: ↓{1} / ↑{2} Mbps (line {3}/{4})"),
    (r"Router: (\d+) μέρες χωρίς διακοπή", "Router: {0} days without restart"),
    (r"Το speedtest σταμάτησε: (.+)", "The speedtest stopped: {0}"),
    (r"Δεν πέτυχε: (.+)\.", "Failed: {0}."),
    (r"✓ Στάλθηκε δοκιμή στο (.+)\. Αν ήρθε, είσαι έτοιμος\.", "✓ Test sent to {0}. If it arrived, you are all set."),
    (r"Τελευταίος έλεγχος (.+?)\. (.+)", "Last check {0}. {1}"),
    (r"Τελευταίος έλεγχος (.+?)\. ?", "Last check {0}. "),
    (r"Τελευταίος έλεγχος (.+)", "Last check {0}"),
    (r"Ειδοποίηση: σφάλμα (.+)", "Notification: error {0}"),
    (r"Ειδοποίηση: (.+)", "Notification: {0}"),
    (r"Ο έλεγχος σταμάτησε: (.+)", "The check stopped: {0}"),
    (r"χάνει λίγα \((\S+)%\)", "loses a little ({0}%)"),
    (r"αργεί", "slow"),
    (r"απαντά", "answers"),
    (r"λίγο αργό", "a bit slow"),
    (r"γρήγορο", "fast"),
    (r"εξαρτάται από: (.+)", "depends on: {0}"),
    (r"πήρε άλλη IP \((.+) αντί για (.+)\): έλεγξε τη σταθερή διεύθυνση", "got another IP ({0} instead of {1}): check the fixed address"),
    (r"(.+): έλεγξε ρεύμα και καλώδια", "{0}: check power and cables"),
    (r"(.+) \(\+(\d+) ακόμα\)", "{0} (+{1} more)"),
    (r"Έλεγξε: (.+)", "Check: {0}"),
    (r"(\d+) router, ίντερνετ και Home Assistant εντάξει", "{0} routers, internet and Home Assistant OK"),
    (r"Ελλιπή στοιχεία από (.+)", "Incomplete data from {0}"),
    (r"(.+): δουλεύει, αλλά το κύριο router δεν δίνει σήμα mesh", "{0}: works, but the main router gives no mesh signal"),
    (r"(.+) \(νέα\)", "{0} (new)"),
    (r"και άλλες (\d+)", "and {0} more"),
    (r"Μπήκε στο δίκτυο: (.+)\. Αν είναι δική σου, δώσ' της όνομα στην εφαρμογή «Δίκτυο»\.",
     "Joined the network: {0}. If it is yours, give it a name in Mesh Monitor."),
    (r"το Home Assistant απάντησε σφάλμα (.+)", "Home Assistant answered with error {0}"),
    (r"Αποτελέσματα   (\d+) / (\d+)", "Results   {0} / {1}"),
    (r"το router δεν δέχτηκε τον κωδικό \(κωδικός απάντησης (.+)\)", "the router rejected the password (response code {0})"),
    (r"στο (.+) κατά το PC \(μερικός έλεγχος, όχι σίγουρο\)", "at {0} according to this PC (partial check, not certain)"),
    (r"Speedtest: (.+)", "Speedtest: {0}"),
]]

_SEPS = ("\n", " · ", "   ·   ", ": ", ", ", "  ")


@functools.lru_cache(maxsize=4096)
def _tr(s: str) -> str:
    if s in EN:
        return EN[s]
    if s in MONTHS:
        return MONTHS[s]
    stripped = s.strip()
    if stripped != s and stripped in EN:                          # «     Πλήρης οθόνη» (κενά μπροστά στο μενού)
        return s[: len(s) - len(s.lstrip())] + EN[stripped] + s[len(s.rstrip()):]
    for rx, tmpl in PATTERNS:
        m = rx.fullmatch(s)
        if m:
            g = [_tr(x) if x else "" for x in m.groups()]
            g = [MONTHS.get(x, re.sub(r"^(\d+),(\d+)$", r"\1.\2", x)) for x in g]     # 4,9 → 4.9
            if "{2}" in tmpl and len(g) > 2 and g[2].startswith(" · "):      # « · μερικός έλεγχος» στο τέλος
                g[2] = " · " + _tr(g[2][3:])
            return tmpl.format(*g)
    for sep in _SEPS:                                             # κομμάτι-κομμάτι: «Κουζίνα · δεν απαντά»
        if sep in s:
            parts = s.split(sep)
            if len(parts) > 1:
                out = sep.join(_tr(p) for p in parts)
                if out != s:
                    return out
    if s.endswith("…") and s[:-1] in EN:
        return EN[s[:-1]] + "…"
    if s.startswith("✓ ") and s[2:] in EN:
        return "✓ " + EN[s[2:]]
    if _GR.search(s):
        MISSES.add(s)
    return s


def tr(s):
    """Μετάφραση για την οθόνη. Στα ελληνικά επιστρέφει ό,τι πήρε."""
    if LANG == "el" or not isinstance(s, str) or not s or not _GR.search(s):
        return s
    return _tr(s)


def install_tk_hook() -> None:
    """Κάθε κείμενο του Tk περνά από το tr(): ετικέτες, κουμπιά, μενού, καμβάς, τίτλοι, λίστες, πίνακες."""
    import tkinter as tk
    from tkinter import ttk
    if getattr(tk, "_i18n_hooked", False):
        return
    tk._i18n_hooked = True

    def fix(d):
        if not isinstance(d, dict) or not any(k in d for k in ("text", "label")):
            return d
        d = dict(d)
        for k in ("text", "label"):
            if isinstance(d.get(k), str):
                d[k] = tr(d[k])
        return d

    orig_options = tk.Misc._options
    tk.Misc._options = lambda self, cnf, kw=None: orig_options(self, fix(cnf), fix(kw))

    orig_title = tk.Wm.wm_title
    def title(self, string=None):
        return orig_title(self, tr(string) if string is not None else None)
    tk.Wm.wm_title = tk.Wm.title = title

    orig_heading = ttk.Treeview.heading
    def heading(self, column, option=None, **kw):
        return orig_heading(self, column, option, **fix(kw))
    ttk.Treeview.heading = heading

    orig_insert = ttk.Treeview.insert
    def insert(self, parent, index, iid=None, **kw):
        if "values" in kw:
            kw["values"] = tuple(tr(v) if isinstance(v, str) else v for v in kw["values"])
        return orig_insert(self, parent, index, iid, **fix(kw))
    ttk.Treeview.insert = insert

    orig_lb = tk.Listbox.insert
    tk.Listbox.insert = lambda self, index, *elements: orig_lb(self, index, *(tr(e) if isinstance(e, str) else e for e in elements))
