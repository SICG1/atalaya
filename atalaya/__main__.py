"""Atalaya: detect offensive tools in your web server log and block them, with proof."""
import argparse
import gzip
import ipaddress
import json
import sys
from collections import Counter

from . import __version__, firewall, i18n, log, rules, watch
from .detector import Detector
from .i18n import t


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


def _parser():
    # shortcut: argparse takes these words from gettext, so they are replaced there; its error texts stay in English
    words = {"usage: ": t("usage"), "options": t("options"), "positional arguments": t("positional"),
             "show this help message and exit": t("help"), "show program's version number and exit": t("version")}
    argparse._ = lambda text: words.get(text, text)
    language = argparse.ArgumentParser(add_help=False)
    language.add_argument("--lang", choices=i18n.LANGUAGES, default=argparse.SUPPRESS, help=t("lang"))
    p = argparse.ArgumentParser(prog="atalaya", description=t("about"), parents=[language])
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    def command(name):
        return sub.add_parser(name, help=t(name), description=t(name), parents=[language])

    s = command("scan")
    s.add_argument("logs", nargs="+")
    s.add_argument("--allow", metavar="FILE", help=t("allow_scan"))
    s.add_argument("--json", action="store_true", help=t("json"))
    w = command("watch")
    w.add_argument("log")
    w.add_argument("--allow", metavar="FILE", help=t("allow_watch"))
    w.add_argument("--block", action="store_true", help=t("block"))
    command("blocked")
    u = command("unblock")
    u.add_argument("address", nargs="?")
    u.add_argument("--all", action="store_true", help=t("all"))
    command("check")
    return p


def main(argv=None):
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("--lang", choices=i18n.LANGUAGES)
    i18n.use(early.parse_known_args(argv)[0].lang or i18n.pick())
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")   # an old terminal must not stop the program
    p = _parser()
    a = p.parse_args(argv)

    try:
        if a.command == "check":
            ruleset = rules.load()
            errors = rules.check(ruleset)
            print("\n".join(errors) or t("rules_ok", n=len(ruleset)))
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
            print(t("summary", total=total, unread=unread, blocked=count["block"], notices=count["observe"]))
            return 0
        if a.command == "watch":
            allow = _allow(a.allow) if a.allow else []
            if a.block:
                if not allow:
                    p.error(t("need_allow"))
                firewall.setup()
            watch.run(a.log, watch.Guard(Detector(rules.load(), allow), a.block))
        elif a.command == "blocked":
            for source, left in firewall.blocked():
                print(source, t("left", n=left) if left else "")
        elif a.command == "unblock":
            if a.all == bool(a.address):
                p.error(t("one_or_all"))
            firewall.unblock_all() if a.all else firewall.unblock(_source(a.address))
            print(t("done"))
    except KeyboardInterrupt:
        return 0
    except (OSError, EOFError, ValueError, RuntimeError) as e:
        print(f"atalaya: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
