"""What Suricata says about the whole network: attacks by any protocol, infected computers and scans.

Suricata watches the packets. Atalaya decides with them, joins them with what it saw in the logs, tells and blocks.
"""
import ipaddress
import os
import subprocess
from functools import lru_cache

FILE = "/var/log/suricata/eve.json"
# Kinds of alert that, when the computer that starts is yours, mean that something is already inside it.
INFECTED = {"a network trojan was detected", "malware command and control activity detected", "domain observed used for c2 detected",
            "crypto currency mining activity detected", "targeted malicious activity was detected", "successful credential theft detected",
            "exploit kit activity detected"}
SERIOUS = 2         # from 1 to 3; the third kind is mostly search engines and common programs
CURIOUS = ("ET INFO ", "ET POLICY ", "ET HUNTING ", "SURICATA ")       # curl, a strange packet: nobody is attacking


@lru_cache(1)
def _ours():
    """Private networks, the addresses of this computer, and what ATALAYA_HOME says."""
    nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1"]
    try:
        r = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=10)
        nets += [line.split()[3].partition("/")[0] for line in r.stdout.splitlines()]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        pass
    nets += [n for n in os.environ.get("ATALAYA_HOME", "").replace(",", " ").split() if n]
    return [ipaddress.ip_network(n, strict=False) for n in nets]


@lru_cache(4096)
def ours(address):
    ip = ipaddress.ip_address(address)
    return any(ip.version == n.version and ip in n for n in _ours())



def touches_ours(net):
    """A block of this network would also close the way to one of your computers."""
    return any(net.version == n.version and net.overlaps(n) for n in _ours())


def read(d):
    """(who, method, text, agent, which request) of an event of Suricata; None if it says nothing for Atalaya; "web" for a request to a website."""
    kind, flow = d.get("event_type"), d.get("flow") or {}
    client, server, port = d.get("src_ip"), d.get("dest_ip"), d.get("dest_port")
    if flow.get("src_ip"):                       # who started, even if the alert is about the answer
        client, server, port = flow["src_ip"], flow["dest_ip"], flow.get("dest_port")
    elif d.get("direction") == "to_client":
        client, server, port = server, client, d.get("src_port")
    if kind == "http":                           # what your computers visit outside is not an attack to you
        return None if client and server and ours(client) and not ours(server) else "web"
    if not client or not server:
        return None
    where = f"[{server}]:{port}" if ":" in server else f"{server}:{port}"
    if kind == "flow":
        quiet = not d.get("app_proto") or d["app_proto"] == "failed"
        if d.get("proto") == "TCP" and quiet and flow.get("pkts_toserver", 9) <= 4 and flow.get("pkts_toclient", 9) <= 2:
            return client, "SCAN", where, "", ""
        return None
    if kind != "alert":
        return None
    a = d["alert"]
    if int(a.get("severity", 3)) > SERIOUS or str(a["signature"]).startswith(CURIOUS):
        return None
    text = f"{str(a['signature'])[:200]} ({where})"
    if ours(client):
        if str(a.get("category", "")).lower() in INFECTED:
            return "@" + client, "NETWORK", "malware: " + text, "", ""
        return ("@" + client, "NETWORK", "inside: " + text, "", "") if ours(server) else None
    # Any server answers the first packet of a false address. Only who received that answer can go on and speak a protocol.
    talked = d.get("proto") == "TCP" and flow.get("pkts_toclient", 0) > 0 and d.get("app_proto") not in (None, "", "failed")
    return (client, "NETWORK" if talked else "UNCONFIRMED", text, str((d.get("http") or {}).get("http_user_agent", "")),
            f"{d.get('flow_id')}/{d.get('tx_id', 0)}")
