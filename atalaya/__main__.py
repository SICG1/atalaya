"""Atalaya: detect offensive tools in your web server log and block them, with proof."""
import argparse
import gzip
import ipaddress
import json
import os
import secrets
import sqlite3
import sys
from collections import Counter

from . import __version__, addresses, connect, crawlers, firewall, i18n, log, mcp, panel, programs, report, rules, walls, watch
from .detector import Detector
from .i18n import t
from .store import Store


def _known(paths):
    return [n for path in paths or () for n in addresses.read(path)]


def _lines(path):
    if path == "-":
        return sys.stdin
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def scan(paths, allow=(), ruleset=None, known=()):
    d = Detector(ruleset or rules.load(), allow, known)
    decisions, total, unread = [], 0, 0
    for path in paths:
        read = log.Reader()
        with _lines(path) as f:
            for line in f:
                event = read(line)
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
    s.add_argument("--known", metavar="FILE", action="append", help=t("known"))
    s.add_argument("--json", action="store_true", help=t("json"))
    s.add_argument("--html", metavar="FILE", help=t("html"))
    w = command("watch")
    w.add_argument("log")
    w.add_argument("--allow", metavar="FILE", help=t("allow_watch"))
    w.add_argument("--known", metavar="FILE", action="append", help=t("known"))
    w.add_argument("--notify", metavar="PLACE", action="append", help=t("notify"))
    w.add_argument("--block", action="store_true", help=t("block"))
    w.add_argument("--wall", metavar="PLACE", action="append", help=t("wall"))
    w.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    b = command("blocked")
    b.add_argument("--wall", metavar="PLACE", action="append", help=t("wall"))
    b.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    u = command("unblock")
    u.add_argument("--wall", metavar="PLACE", action="append", help=t("wall"))
    u.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    u.add_argument("address", nargs="?")
    u.add_argument("--all", action="store_true", help=t("all"))
    n = command("panel")
    n.add_argument("logs", nargs="+")
    n.add_argument("--files", metavar="FOLDER", action="append", help=t("files"))
    n.add_argument("--ignore", metavar="PATTERN", action="append", help=t("ignore"))
    n.add_argument("--programs", action="store_true", help=t("programs"))
    n.add_argument("--port", type=int, default=8460, help=t("port"))
    n.add_argument("--db", metavar="FILE", default="atalaya.db", help=t("db"))
    n.add_argument("--keep", metavar="DAYS", type=int, default=90, help=t("keep"))
    n.add_argument("--allow", metavar="FILE", help=t("allow_watch"))
    n.add_argument("--known", metavar="FILE", action="append", help=t("known"))
    n.add_argument("--notify", metavar="PLACE", action="append", help=t("notify"))
    n.add_argument("--block", action="store_true", help=t("block"))
    n.add_argument("--wall", metavar="PLACE", action="append", help=t("wall"))
    n.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    command("programs").add_argument("--json", action="store_true", help=t("json"))
    m = command("mcp")
    m.add_argument("--db", metavar="FILE", default="atalaya.db", help=t("db"))
    c = command("connectors")
    c.add_argument("name", nargs="?")
    c.add_argument("--try", metavar="PLACE", dest="attempt", help=t("try"))
    command("check")
    return p


def _connectors(a):
    found = connect.load()
    if a.attempt:
        name = a.attempt.partition("=")[0].partition("#")[0]
        if found.get(name, {}).get("does") == "block":
            raise ValueError(t("only_tells"))
        place = connect.Teller(a.attempt)
        place.send(connect.alert("203.0.113.9", "block", [{"rule": "AT-0000", "title": t("trial"), "evidence": "atalaya connectors --try"}],
                                 applied=False, message="Atalaya: 203.0.113.9 - " + t("trial")))
        print(t("done"))
        return 0
    if a.name:
        c = found.get(a.name)
        if not c:
            raise ValueError(f"{a.name}?")
        print(c["title"], *([" ".join(c.get("also", ()))] if c.get("also") else []), sep="\n")
        print("--wall" if c["does"] == "block" else "--notify", f"'{c['example']}'")
        if "key" in c.get("needs", ()) or connect.SECRET.search(str(c.get("headers", ""))):
            print(f"ATALAYA_{a.name.upper()}_KEY")
        print(*filter(None, [c.get("how"), c["docs"], t("tested", p=f"{c['title']} {c['tested']}" if c["tested"][0].isdigit() else c["tested"]) if c.get("tested") else t("untested")]), sep="\n")
        return 0
    for does, option in (("tell", "--notify"), ("block", "--wall")):
        print(option)
        for name, c in [("nftables", {"does": "block", "title": "nftables"}), *found.items()]:
            if c["does"] == does:
                print(f"  {name:<15}{', '.join([c['title'], *c.get('also', ())])}")
    return 0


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
        if a.command == "connectors":
            return _connectors(a)
        asked = [*(getattr(a, "wall", None) or ()), *([f"nginx={a.nginx}"] if getattr(a, "nginx", None) else ())]
        wall = walls.build(asked)
        if a.command == "check":
            ruleset = rules.load()
            errors = rules.check(ruleset)
            print("\n".join(errors) or t("rules_ok", n=len(ruleset)))
            return 1 if errors else 0
        if a.command == "mcp":
            for stream in (sys.stdin, sys.stdout):
                stream.reconfigure(encoding="utf-8", errors="replace")
            mcp.serve(mcp.Server(Store(a.db, only_read=True), rules.load()))
            return 0
        if a.command == "programs":
            found = programs.check()
            if found is None:
                raise RuntimeError(t("no_programs"))
            for x in found:
                if a.json:
                    print(json.dumps(x))
                elif x["exploited"] or x["update"]:
                    print(x["name"], x["version"], f"({len(x['flaws'])})", *x["exploited"])
            if not a.json:
                print(t("programs_summary", n=len(found), u=sum(x["update"] for x in found), k=sum(bool(x["exploited"]) for x in found)))
            return 0
        if a.command == "scan":
            decisions, total, unread = scan(a.logs, addresses.read(a.allow) if a.allow else (), known=_known(a.known))
            if a.html:
                with open(a.html, "w", encoding="utf-8", errors="backslashreplace") as f:
                    f.write(report.page(decisions, total, unread))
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
        if a.command in ("watch", "panel"):
            allow = addresses.read(a.allow) if a.allow else []
            notify = connect.Tellers(map(connect.Teller, a.notify)) if a.notify else None
            if a.command == "watch" and a.block and (watch.command(a.log) or ("",))[0]:
                p.error(t("only_watched"))
            if a.block:
                if not allow:
                    p.error(t("need_allow"))
                wall.setup()
            detector = Detector(rules.load(), allow, _known(a.known), crawlers.Impostors())
            if a.command == "watch":
                watch.run(a.log, watch.Guard(detector, a.block, fw=wall, notify=notify))
                return 0
            guard = watch.Guard(detector, a.block, open(os.devnull, "w"), fw=wall, notify=notify)
            os.umask(0o077)                    # it keeps the addresses of visitors: only for its owner
            for name in (a.db, a.db + "-wal", a.db + "-shm"):
                if os.path.exists(name):
                    os.chmod(name, 0o600)      # it may come from an older version
            engine = panel.Engine(Store(a.db), detector, guard, a.logs, a.keep, a.files or (), a.ignore or (), a.programs)
            key = secrets.token_urlsafe(18)
            http = panel.server(engine, a.port, key)
            engine.run()
            print(t("open_panel"), f"http://127.0.0.1:{a.port}/#{key}", sep="\n", flush=True)
            http.serve_forever()
        elif a.command == "blocked":
            for source, left in wall.blocked():
                print(source, t("left", n=left) if left else "")
        elif a.command == "unblock":
            if a.all == bool(a.address):
                p.error(t("one_or_all"))
            wall.unblock_all() if a.all else wall.unblock(_source(a.address))
            print(t("done"))
    except KeyboardInterrupt:
        return 0
    except (OSError, EOFError, ValueError, RuntimeError, sqlite3.Error) as e:
        print(f"atalaya: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
