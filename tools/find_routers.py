"""Find your Xiaomi routers and mesh nodes, and print the "routers" block for config/known.json.

READ-ONLY: it logs in to the main router, reads the device list and the mesh map, and logs out. It changes nothing.

Usage (from the app folder):
    py -X utf8 tools\\find_routers.py                 # main router at 192.168.31.1
    py -X utf8 tools\\find_routers.py 192.168.1.1     # if your main router has another address

Password: if you already saved it in the app («•••» → Router password), it is used from there (Windows DPAPI).
Otherwise you are asked for it here; it is not shown on screen and not saved."""
from __future__ import annotations

import getpass
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from netcheck import probes, run, secret  # noqa: E402
from netcheck.router import BadPassword, CertChanged, Router, RouterError  # noqa: E402

LEGACY = ("AX1800", "RA67")          # older models that need "legacy_tls": true


def slug(name: str, used: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "node"
    key, n = base, 2
    while key in used:
        key, n = f"{base}_{n}", n + 1
    used.add(key)
    return key


def topo_nodes(topo: dict | None) -> list[dict]:
    out = []

    def walk(n):
        if isinstance(n, dict):
            out.append(n)
            for leaf in n.get("leafs") or []:
                walk(leaf)
    walk((topo or {}).get("graph"))
    return out


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "192.168.31.1"
    password = None
    if run.SECRET.exists():
        try:
            password = secret.load(run.SECRET)
            print("Using the password saved in the app.")
        except Exception:
            password = None
    if not password:
        password = getpass.getpass(f"Admin password of the router at {host} (not shown, not saved): ")
    if not password:
        print("No password, nothing to do.")
        return 1

    r = Router(run.PIN, host=host, timeout=10)
    try:
        r.login(password)
        try:
            devices, topo = r.read("devices"), r.read("topo")
        finally:
            r.logout()
    except BadPassword:
        print("The router rejected the password. Check it and try again.")
        return 1
    except CertChanged:
        print(f"The router's certificate changed. If you reset or updated it yourself, delete {run.PIN} and try again.")
        return 1
    except (RouterError, OSError) as e:
        print(f"Could not reach the router at {host}: {e}")
        return 1

    graph = topo_nodes(topo)
    main_name = (graph[0].get("name") if graph else None) or "Main router"
    probes.ping_once(host, 1000)                    # so that Windows has the router in its ARP table
    arp = probes.arp_table(host.rsplit(".", 1)[0] + ".")
    main_mac = next((mac for mac, ip in arp.items() if ip == host), None)

    used: set[str] = set()
    routers = [{"key": slug(main_name, used), "name": main_name, "role": "main router", "ip": host,
                "macs": [main_mac] if main_mac else []}]
    models = {n.get("ip"): (n.get("hardware") or "") for n in graph}
    order = {n.get("ip"): i for i, n in enumerate(graph)}        # order of the mesh map: main router first, then outwards
    found = []
    for d in (devices or {}).get("list") or []:
        if not d.get("isap"):                       # mesh nodes are marked with isap in the router's device list
            continue
        name = d.get("name") or d.get("oname") or "Mesh node"
        ip = next((i.get("ip") for i in d.get("ip") or [] if isinstance(i, dict) and i.get("ip")), None)
        model = f'{d.get("oname") or ""} {models.get(ip, "")}'
        node = {"key": slug(name, used), "name": name, "role": "mesh", "ip": None, "macs": [probes.norm_mac(d["mac"])]}
        if any(x in model.upper() for x in LEGACY):
            node["legacy_tls"] = True               # still HTTPS, with an older cipher these models need
            node["mesh_signal"] = False             # and they never appear on the mesh map
        found.append((order.get(ip, 999), node))
        print(f"  found mesh node: {name}  ({d.get('oname') or '?'}, now at {ip or '?'})")
    routers += [n for _, n in sorted(found, key=lambda x: x[0])]

    print(f"  main router: {main_name} at {host}" + ("" if main_mac else "  (MAC not found in ARP: add it by hand, or leave it empty)"))
    if len(routers) == 1:
        print("  No mesh nodes found. If you have some, check that they are switched on and joined to the mesh.")
    print("\nPaste this into config/known.json, replacing the \"routers\" block (you can rename the \"name\" values):\n")
    print('"routers": ' + json.dumps(routers, ensure_ascii=False, indent=1) + ",")
    print('\n"ip": null means the app finds the node\'s address by itself from its MAC.')
    print('Nodes are listed in mesh order. If a node connects through one that is not the previous in the list, add "parent": "<that key>".')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
