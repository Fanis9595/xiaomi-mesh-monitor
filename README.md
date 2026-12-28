# Xiaomi Mesh Monitor

A **read-only** Windows desktop dashboard for **Xiaomi mesh Wi-Fi routers**. At a glance it shows:
- which router and node answers;
- how well each mesh node links to the next;
- which devices are connected, on which node and band;
- which devices have a weak signal;
- whether an unknown device has joined.

![Mesh Monitor: one sentence on top, the mesh path, devices per node, speed and who is home (example data)](docs/screenshot.png)

> Independent project, not affiliated with Xiaomi. It uses the same local API that the router's own admin page uses.
> **The app opens in English.** Greek is also available: **«•••» → English / Ελληνικά**.

## Features

- **One-line verdict at the top:** "all good", or exactly what is wrong and where.
- **Path view:** Internet → main router → mesh nodes, with mesh link quality from the router's topology graph.
- **Devices:** tabs for *inside / unknown / weak signal / offline*. Each shows node, band (2.4G / 5G / wired), signal and how long it has been connected.
- **Speedtest** on demand (speed.cloudflare.com), with a history chart.
- **Optional:**
  - a Home Assistant health check;
  - "watched" devices, e.g. a PC that must always be on;
  - a **phone notification through Home Assistant** when an unknown device joins (once per device).
- Optional automatic check every 10 minutes.

## Safety by design

- **It never changes router settings.** No reboots and no port changes. It only calls a fixed allow-list of read-only API endpoints (`READ_ONLY_APIS` in `netcheck/router.py`).
  - Endpoints that return Wi-Fi or PPPoE passwords are never called, or their secrets are never kept.
- **The admin password is encrypted with Windows DPAPI** (`secrets/router.bin`). Only your Windows account on your PC can decrypt it, and it is never stored in plain text.
- **HTTPS only, with certificate pinning** (trust on first use). If the router's certificate changes, the app stops and does not send the password.
- **The Home Assistant token is also kept with DPAPI.** It is sent only if, in the same check, the HA address still has the MAC address you configured.
- **Everything stays on your PC.** `config/`, `data/` and `secrets/` are git-ignored.

## Tested hardware

| Model | Role |
|---|---|
| Xiaomi RD23 (AX3000T) | main router and node |
| Xiaomi RD03 v2 (China version) | node |
| Xiaomi RA67 (AX1800) | node; needs `"legacy_tls": true` |

Other models with the same MiWiFi web API will probably work too, but they are untested.

## Requirements

- **Windows 10/11** (it uses DPAPI and the Windows ICMP API), **Python 3.12+** and **Pillow**.

## First run, step by step

1. **Download** the code: green **Code** button → **Download ZIP**, then unzip it anywhere.
2. **Install** Python 3.12+ from [python.org](https://www.python.org/downloads/) and then Pillow:
   ```powershell
   py -m pip install pillow
   ```
3. **Create your config:** copy `config\known.example.json` to `config\known.json`.
   If your main router is not at `192.168.31.1` (the Xiaomi default), change the `"ip"` of the first router.
4. **Find your routers automatically** (read-only; it asks for the router admin password and does not save it):
   ```powershell
   py -X utf8 tools\find_routers.py
   ```
   It prints a ready `"routers"` block with every mesh node's name and MAC, in mesh order.
   Paste it into `config\known.json` in place of the example `"routers"` block.
5. **Open the app:**
   ```powershell
   pyw -X utf8 diktyo.py
   ```
   (Tip: make a desktop shortcut to `pyw.exe -X utf8 "<folder>\diktyo.py"` with `diktyo.ico` as its icon.)
6. **Save the password in the app:** **«•••» → Router password**. Use the **admin password of the router's web page**
   (the one you use at `http://192.168.31.1`), **not** the Wi-Fi password. All mesh nodes use the same one.
   Without it the app still works, but only with ping and the ARP table (fewer details).
7. **Name your devices:** click a device in the list → type a name → **Save**. Unknown devices are the ones without a name.

**Optional:**
- **Home Assistant:** set `home_assistant` (its IP) and `home_assistant_mac` in `known.json`.
  Then **«•••» → Phone notifications** shows, step by step, how to create the token, and sends a test message.
- **Watched devices** (e.g. a PC that must always be on): the `watch` list in `known.json`.
- **Automatic check** every 10 minutes: **«•••» → Automatic check**.

## How a check works

Press **Check now** (or F5). Within a few seconds the app:
1. pings the internet (1.1.1.1, 8.8.8.8), tests DNS, pings every router and Home Assistant,
   and gently pings the local network so that Windows lists every device in its ARP table;
2. logs in to the **main router** over HTTPS (pinned certificate), reads the status, the device list, the mesh map and
   the Wi-Fi signal of each device, and logs out;
3. only if the main router accepted the password and the node answers: reads each **mesh node**'s status and its own Wi-Fi devices;
4. turns all this into colours and one sentence at the top, and keeps a small history in `data\` (7 days),
   used by the 24-hour / 7-day strips in the device and internet windows.

The speedtest runs **only** when you press **Speedtest**.

## Troubleshooting

| You see | What to do |
|---|---|
| "known.json cannot be read…" | `config\known.json` is missing or has a typo (a missing comma or quote). Start again from `known.example.json`. |
| "The router rejected the password…" | The app deleted the saved password. Enter the right one again from **«•••» → Router password**. |
| "The router showed a different certificate…" | Normal after a **reset or firmware update** you did yourself: delete `data\router_cert_sha256.txt` (or `data\<key>_cert_sha256.txt` for a node) and check again. If you did not reset or update anything, do not delete it. |
| A node shows **✕** (not answering) | Check its power and cable; restart it from the router's own page or app if needed. Nodes after it in the chain depend on it. |
| A node shows **?** or grey | No measurement this time (no password, or the mesh map did not include it). Older models such as the AX1800 never appear on the map: set `"mesh_signal": false` for them (`find_routers.py` does it for you). |
| AX1800 (RA67) cannot be read | Add `"legacy_tls": true` to that node (`find_routers.py` does it for you). It is still HTTPS, only with an older cipher. |
| "Cloudflare asked us to wait a few minutes" | Too many speedtests in a row. Wait a few minutes. |
| "Mesh Monitor is already open." | Only one window runs at a time. Look for it in the taskbar. |

Tests (no router or network needed):

```powershell
py -X utf8 tests\test_logic.py
```

Do the same for the other `tests\test_*.py` files.

## Notes

- Language: English by default; Greek from **«•••» → English / Ελληνικά** (remembered in `data/ui.json`).
- Xiaomi's mesh "signal grade" (0/1/2) is **not** dBm. Only 0 is treated as a problem.
- The device signal is reported in half-dB: dBm ≈ signal/2 − 100.

License: MIT.

---

# Ελληνικά

Ένα απλό παράθυρο για τα Windows που σου λέει με μία ματιά αν το **Xiaomi mesh** του σπιτιού σου είναι εντάξει:
ποιο router απαντά, πόσο καλά «πιάνει» ο ένας κόμβος τον άλλον, ποιες συσκευές είναι μέσα, ποια έχει αδύναμο σήμα
και αν μπήκε κάποια άγνωστη. (Η εικόνα πιο πάνω έχει ψεύτικα, ενδεικτικά στοιχεία.)

**Μόνο διαβάζει.** Δεν αλλάζει ρυθμίσεις, δεν κάνει επανεκκινήσεις, δεν ανοίγει θύρες και δεν στέλνει τίποτα έξω από το σπίτι σου.
Η μόνη εξαίρεση είναι το speedtest, και αυτό μόνο όταν το πατήσεις εσύ.

> Ανεξάρτητο έργο, χωρίς σχέση με τη Xiaomi. Χρησιμοποιεί το ίδιο τοπικό API που χρησιμοποιεί και η σελίδα διαχείρισης του router.

## Τι δείχνει

- **Μία φράση πάνω:** «Όλα καλά στο σπίτι», ή τι ακριβώς φταίει και πού (π.χ. «Κουζίνα: χάνει πακέτα»).
- **Διαδρομή:** Ίντερνετ → κύριο router → κόμβοι mesh. Το σήμα κάθε κόμβου προέρχεται από τον χάρτη του mesh.
- **Συσκευές:** τέσσερις καρτέλες, για όσες είναι μέσα, τις άγνωστες, όσες έχουν αδύναμο σήμα και όσες είναι εκτός. Από ποιο router πιάνει η καθεμία, σε 2.4G, 5G ή καλώδιο, και πόση ώρα είναι μέσα.
- **Ταχύτητα:** speedtest με ένα κουμπί (speed.cloudflare.com), με γράφημα από τις προηγούμενες μετρήσεις.
- **Προαιρετικά:** Home Assistant (απαντά ή όχι) και συσκευές «υπό παρακολούθηση» (π.χ. ένα PC που πρέπει να είναι πάντα ανοιχτό).
- **Προαιρετικά:** ειδοποίηση στο κινητό μέσω Home Assistant, όταν μπει άγνωστη συσκευή (μία φορά για κάθε συσκευή).
- Αυτόματος έλεγχος κάθε 10 λεπτά, αν τον ενεργοποιήσεις.

## Τι χρειάζεσαι

- **Windows 10 ή 11:** ο κωδικός φυλάγεται με την κρυπτογράφηση των Windows (DPAPI) και τα ping γίνονται με το API των Windows.
- **Python 3.12** ή νεότερη, από το [python.org](https://www.python.org/downloads/).
- **Pillow**, για τα στρογγυλεμένα και λεία σχήματα:
  ```powershell
  py -m pip install pillow
  ```
- Router Xiaomi με τη νέα σελίδα διαχείρισης (MiWiFi).
  - **Δοκιμασμένα:** RD23 (AX3000T) ως κύριο και κόμβος, RD03 v2 (κινέζικη έκδοση) ως κόμβος, RA67 (AX1800) ως κόμβος.
  - Άλλα μοντέλα με το ίδιο API μάλλον δουλεύουν, αλλά δεν έχουν δοκιμαστεί.

## Εγκατάσταση, βήμα βήμα

1. Κατέβασε τον φάκελο: πράσινο κουμπί **Code** → **Download ZIP**, και αποσυμπίεσέ τον.
2. Αντέγραψε το `config\known.example.json` ως `config\known.json`. Αν το κύριο router δεν είναι στο `192.168.31.1`, άλλαξε το `"ip"` του πρώτου.
3. **Βρες τα router σου αυτόματα** (μόνο ανάγνωση· ζητά τον κωδικό διαχείρισης και δεν τον κρατά):
   ```powershell
   py -X utf8 tools\find_routers.py
   ```
   Τυπώνει έτοιμο το κομμάτι `"routers"` με όνομα και MAC κάθε κόμβου, με τη σειρά του mesh. Βάλ' το στο `config\known.json`.
4. Άνοιξε την εφαρμογή:
   ```powershell
   pyw -X utf8 diktyo.py
   ```
5. Από το «•••» → **Router password** (ή «Κωδικός router» στα ελληνικά), γράψε τον κωδικό **της σελίδας διαχείρισης** του router,
   **όχι** του Wi-Fi. Ο ίδιος ισχύει για όλους τους κόμβους. Χωρίς κωδικό η εφαρμογή βλέπει λιγότερα (μόνο ping και ARP).
6. Δώσε ονόματα στις συσκευές: κλικ σε συσκευή → όνομα → **Αποθήκευση**.
7. Για ελληνικά: «•••» → **English / Ελληνικά**.

**Αν κάτι δεν πάει καλά:** δες τον πίνακα **Troubleshooting** πιο πάνω. Το πιο συχνό: μετά από reset ή ενημέρωση του router
σβήνεις το `data\router_cert_sha256.txt`, μόνο αν το reset το έκανες εσύ.

## Ασφάλεια: πώς προσέχει

- Ο κωδικός **δεν γράφεται ποτέ σε απλό κείμενο**. Τον κρυπτογραφούν τα Windows (DPAPI) στο `secrets\router.bin`, και τον ανοίγει μόνο ο δικός σου λογαριασμός στο δικό σου PC.
- Η σύνδεση στο router γίνεται **μόνο με HTTPS**. Την πρώτη φορά η εφαρμογή κρατά το αποτύπωμα του πιστοποιητικού του router (`data\*_cert_sha256.txt`).
  Αν αλλάξει (π.χ. μετά από reset ή ενημέρωση), **σταματά και δεν στέλνει κωδικό**. Αν το reset το έκανες εσύ, σβήσε το αρχείο του αποτυπώματος.
- Διαβάζει μόνο μια **λίστα επιτρεπόμενων** εντολών ανάγνωσης (`READ_ONLY_APIS` στο `netcheck\router.py`).
  Εντολές που επιστρέφουν κωδικούς Wi-Fi ή PPPoE **δεν καλούνται** ή δεν κρατιούνται.
- Από τους κόμβους mesh διαβάζει μόνο την κατάσταση και τις συσκευές τους.
- Το κλειδί του Home Assistant (για τις ειδοποιήσεις) κρυπτογραφείται επίσης με DPAPI.
  Στέλνεται **μόνο** αν η διεύθυνση του Home Assistant έχει στον ίδιο έλεγχο τη MAC που όρισες. Έτσι, αν την IP την πάρει άλλο μηχάνημα, δεν του δίνεται το κλειδί.
- Όλα μένουν στο PC σου: `config\`, `data\`, `secrets\`. Το `.gitignore` τα κρατά έξω από το git.

## Αρχεία

| Αρχείο | Τι κάνει |
|---|---|
| `diktyo.py` | το παράθυρο (Tkinter) |
| `netcheck\router.py` | σύνδεση στο router, μόνο ανάγνωση |
| `netcheck\probes.py` | ping, ARP, DNS, Home Assistant, ταχύτητα καλωδίου |
| `netcheck\logic.py` | από τις μετρήσεις στα χρώματα και τη φράση |
| `netcheck\run.py` | ένας πλήρης έλεγχος |
| `netcheck\notify.py` | ειδοποίηση στο κινητό μέσω Home Assistant |
| `netcheck\speed.py` | speedtest |
| `netcheck\theme.py` | όλα τα χρώματα |
| `netcheck\i18n.py` | αγγλικά / ελληνικά |
| `tools\find_routers.py` | βρίσκει τα router και τους κόμβους για το `known.json` |
| `tests\` | τα τεστ |

## Τεστ

```powershell
py -X utf8 tests\test_logic.py
```

Το ίδιο τρέχει και για `test_check_offline.py`, `test_links.py`, `test_observations.py`, `test_review.py` και `test_notify.py`.
Δεν χρειάζονται ούτε router ούτε δίκτυο.

## Όρια

- Μόνο **Windows**.
- Ανοίγει στα **αγγλικά**. Για ελληνικά: «•••» → **English / Ελληνικά** (το θυμάται).
- Ο «βαθμός» σήματος του mesh (0/1/2) που δίνει η Xiaomi **δεν** είναι dBm. Μόνο το 0 θεωρείται πρόβλημα.
- Το σήμα των συσκευών έρχεται σε μισά dB: dBm ≈ signal/2 − 100.

