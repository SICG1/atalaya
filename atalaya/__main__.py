"""Atalaya: detect offensive tools in your web server log and block them, with proof."""
import argparse
import gzip
import ipaddress
import json
import sys
from collections import Counter

from . import __version__, firewall, log, rules, watch
from .detector import Detector


def _allow(path):
    with open(path, encoding="utf-8") as f:
        nets = [line.partition("#")[0].strip() for line in f]
    nets = [n for n in nets if n]
    for n in nets:
        ipaddress.ip_network(n, strict=False)
    return nets


def _lines(path):
    if path == "-":
        return sys.stdin
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def scan(paths, allow=(), ruleset=None):
    d = Detector(ruleset or rules.load(), allow)
    decisions, total, unread = [], 0, 0
    for path in paths:
        with _lines(path) as f:
            for line in f:
                event = log.parse(line)
                if event is None:
                    unread += 1
                    continue
                total += 1
                decision = d.feed(event)
                if decision:
                    decisions.append(decision)
    return decisions, total, unread


def _source(text):
    net = ipaddress.ip_network(text, strict=False)
    return log.source_of(str(net.network_address))


def main(argv=None):
    p = argparse.ArgumentParser(prog="atalaya", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="read finished logs and say what was found")
    s.add_argument("logs", nargs="+")
    s.add_argument("--allow", metavar="FILE", help="addresses that are never reported, one per line")
    s.add_argument("--json", action="store_true")
    w = sub.add_parser("watch", help="follow a live log; observes unless --block is given")
    w.add_argument("log")
    w.add_argument("--allow", metavar="FILE", help="addresses that are never blocked, one per line")
    w.add_argument("--block", action="store_true", help="really block, with nftables (needs root and --allow)")
    sub.add_parser("blocked", help="list what is blocked now")
    u = sub.add_parser("unblock", help="release one address, or everything")
    u.add_argument("address", nargs="?")
    u.add_argument("--all", action="store_true")
    sub.add_parser("check", help="prove every rule with its own examples")
    a = p.parse_args(argv)

    try:
        if a.command == "check":
            ruleset = rules.load()
            errors = rules.check(ruleset)
            print("\n".join(errors) or f"{len(ruleset)} rules, all examples pass")
            return 1 if errors else 0
        if a.command == "scan":
            decisions, total, unread = scan(a.logs, _allow(a.allow) if a.allow else ())
            if a.json:
                for d in decisions:
                    print(json.dumps(vars(d), ensure_ascii=False))
                return 0
            for d in decisions:
                if d.action == "block":
                    print(f"{d.source}: " + "; ".join(f"{r['title']} [{r['rule']}] {r['evidence']!a}" for r in d.reasons))
            count = Counter(d.action for d in decisions)
            print(f"{total} requests read, {unread} unreadable lines, "
                  f"{count['block']} would be blocked, {count['observe']} notices")
            return 0
        if a.command == "watch":
            allow = _allow(a.allow) if a.allow else []
            if a.block:
                if not allow:
                    p.error("--block needs --allow with your own addresses, so you cannot lock yourself out")
                firewall.setup()
            watch.run(a.log, watch.Guard(Detector(rules.load(), allow), a.block))
        elif a.command == "blocked":
            for source, left in firewall.blocked():
                print(source, f"{left} s left" if left else "")
        elif a.command == "unblock":
            if a.all == bool(a.address):
                p.error("give one address or --all")
            firewall.unblock_all() if a.all else firewall.unblock(_source(a.address))
            print("done")
    except KeyboardInterrupt:
        return 0
    except (OSError, EOFError, ValueError, RuntimeError) as e:
        print(f"atalaya: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
