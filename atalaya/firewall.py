"""Block with nftables, in a table of our own. Nothing else in the firewall is touched."""
import json
import subprocess

TABLE = "atalaya"


def _nft(script):
    r = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True)
    if r.returncode:
        raise RuntimeError(f"nft: {r.stderr.strip()}")


def setup():
    """Create the table. Safe to repeat: existing blocks are kept."""
    _nft(f"""
table inet {TABLE} {{
  set v4 {{ type ipv4_addr; flags timeout; size 65536; }}
  set v6 {{ type ipv6_addr; flags interval, timeout; size 65536; }}
  set login4 {{ type ipv4_addr; flags timeout; size 65536; }}
  set login6 {{ type ipv6_addr; flags interval, timeout; size 65536; }}
  chain input {{ type filter hook input priority -10; policy accept; }}
  chain forward {{ type filter hook forward priority -10; policy accept; }}
}}
flush chain inet {TABLE} forward
add rule inet {TABLE} forward ip saddr @v4 drop comment "containers, and the computers behind this one"
add rule inet {TABLE} forward ip6 saddr @v6 drop
flush chain inet {TABLE} input
add rule inet {TABLE} input ip saddr @login4 drop
add rule inet {TABLE} input ip6 saddr @login6 drop
add rule inet {TABLE} input tcp dport 22 accept comment "never lock out the administrator"
add rule inet {TABLE} input ip saddr @v4 drop
add rule inet {TABLE} input ip6 saddr @v6 drop
""")


def _set(source, login=False):
    return ("login" if login else "v") + ("6" if ":" in source else "4")


def block(source, seconds, login=False):
    """With login, the address cannot reach port 22 either."""
    command = f"add element inet {TABLE} {_set(source, login)} {{ {source} timeout {int(seconds)}s }}\n"
    try:
        _nft(command)
    except RuntimeError:       # another program may have reloaded the firewall and taken our table with it
        setup()
        _nft(command)


def unblock(source):
    failed = []
    for login in (False, True):
        try:
            _nft(f"delete element inet {TABLE} {_set(source, login)} {{ {source} }}\n")
        except RuntimeError as e:
            failed.append(e)
    if len(failed) == 2:
        raise failed[0]


def unblock_all():
    _nft(f"flush set inet {TABLE} v4\nflush set inet {TABLE} v6\nflush set inet {TABLE} login4\nflush set inet {TABLE} login6\n")


def remove():
    _nft(f"delete table inet {TABLE}\n")


def blocked():
    found = {}
    for name in ("v4", "v6", "login4", "login6"):
        r = subprocess.run(["nft", "-j", "list", "set", "inet", TABLE, name], text=True, capture_output=True)
        if r.returncode:
            raise RuntimeError(f"nft: {r.stderr.strip()}")
        for item in json.loads(r.stdout)["nftables"]:
            for e in item.get("set", {}).get("elem", []):
                e = e.get("elem", e) if isinstance(e, dict) else {"val": e}
                v = e["val"]
                if isinstance(v, dict):
                    v = f"{v['prefix']['addr']}/{v['prefix']['len']}" if "prefix" in v else str(v)
                found[v] = max(found.get(v, 0), e.get("expires") or 0)
    return list(found.items())
