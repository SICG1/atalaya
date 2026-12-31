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

from . import __version__, addresses, crawlers, firewall, i18n, log, mcp, panel, programs, report, rules, watch
from .detector import Detector
from .i18n import t
from .nginx import Nginx
from .notify import Notifier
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
    s.add_argument("--known", metavar="FILE", action="append", help=t("known"))
    s.add_argument("--json", action="store_true", help=t("json"))
    s.add_argument("--html", metavar="FILE", help=t("html"))
    w = command("watch")
    w.add_argument("log")
    w.add_argument("--allow", metavar="FILE", help=t("allow_watch"))
    w.add_argument("--known", metavar="FILE", action="append", help=t("known"))
    w.add_argument("--notify", metavar="URL", help=t("notify"))
    w.add_argument("--block", action="store_true", help=t("block"))
    w.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    command("blocked").add_argument("--nginx", metavar="FILE", help=t("nginx"))
    u = command("unblock")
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
    n.add_argument("--notify", metavar="URL", help=t("notify"))
    n.add_argument("--block", action="store_true", help=t("block"))
    n.add_argument("--nginx", metavar="FILE", help=t("nginx"))
    command("programs").add_argument("--json", action="store_true", help=t("json"))
    m = command("mcp")
    m.add_argument("--db", metavar="FILE", default="atalaya.db", help=t("db"))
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

    wall = Nginx(a.nginx) if getattr(a, "nginx", None) else firewall
    try:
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
            notify = Notifier(a.notify) if a.notify else None
            if a.command == "watch" and a.block and watch.command(a.log) and a.log != watch.JOURNAL:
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
