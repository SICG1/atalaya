"""A web panel for the people who watch. It listens only on this computer and asks for a key."""
import csv
import gzip
import hmac
import io
import json
import secrets
import socket
import sqlite3
import sys
import threading
import time
from collections import deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, files, i18n, log, programs, tools, watch
from .detector import Decision

UI = Path(__file__).with_name("ui")
FILES = {"/": "index.html", "/panel.css": "panel.css", "/panel.js": "panel.js", "/icon.svg": "icon.svg"}
BEFORE = 20                   # requests of each address kept in case it becomes an alert
REMEMBERED = 5000             # addresses
MAX_BODY = 65536
MAX_LISTENERS = 50
LOOK_EVERY = 60               # seconds between two looks at the watched files
ASK_EVERY = 86400             # and between two questions about the installed programs
HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
           "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                      "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}


class Engine:
    """Reads the logs and turns decisions into alerts."""

    def __init__(self, store, detector, guard, paths, keep_days=90, watched=(), ignore=(), programs=False):
        self.store, self.detector, self.guard, self.paths, self.keep = store, detector, guard, paths, keep_days * 86400
        self.rules = [*detector.agent_patterns, *detector.patterns, *detector.counting, *detector.login_rules, *detector.host_patterns]
        self.lock = threading.RLock()           # the detector is not made for two threads
        self.recent, self.live, self.minutes = {}, {}, {}
        self.distant = {}                       # one detector for each other server
        self.logs = {p: {"path": p, "read": 0, "unread": 0, "last": None, "error": "", "ready": False} for p in paths}
        self.version, self.changed = 0, threading.Condition()
        self.files = files.Watched(store, watched, ignore)
        self.folders = {r: {"path": r, "files": 0, "last": None, "error": ""} for r in self.files.roots}
        self.programs = {"on": programs, "last": None, "error": "", "list": []}
        self.name = "@" + socket.gethostname()

    def announce(self):
        with self.changed:
            self.version += 1
            self.changed.notify_all()

    def feed(self, event, act=True, tell=False):
        """Returns True when an alert was opened or changed. With tell, nobody is blocked but the team is told."""
        if event.source.startswith("@"):
            return self._inside(event, act or tell)
        if event.method != "LOGIN":
            count = self.minutes.setdefault(int(event.time // 60), [0, 0])
            count[0] += 1
            count[1] += event.status >= 400
        alert_id, seen = self.live.get(event.source, (None, 0))
        if alert_id and event.time - seen > 3600:
            alert_id = None
            del self.live[event.source]
        if alert_id:
            self.live[event.source] = (alert_id, event.time)
            self.store.request(alert_id, event)
        else:
            q = self.recent.pop(event.source, None) or deque(maxlen=BEFORE)
            self.recent[event.source] = q       # ordered by last use
            q.append(event)
            if len(self.recent) > REMEMBERED:
                del self.recent[next(iter(self.recent))]
        decision = self._detector(event).feed(event)
        if decision is None:
            return bool(alert_id)
        before = [] if alert_id else list(self.recent.pop(event.source, ()))
        alert_id = self.store.report(decision, tools.identify(event.agent), before)
        self.live[event.source] = (alert_id, event.time)
        if len(self.live) > REMEMBERED:
            del self.live[next(iter(self.live))]
        if tell and decision.action == "block":
            self.guard.tell(decision, server=event.host)
        elif (act or tell) and decision.action == "observe":
            self.guard.tell(decision, server=event.host)
        if act and decision.action == "block":
            record = self.guard.handle(decision)
            if record and record["applied"]:
                self.store.block(alert_id, "on")
                self.store.note(alert_id, "Atalaya", "block", record.get("why", ""))
            elif record and self.guard.block:
                self.store.note(alert_id, "Atalaya", "refused", record["why"])
        return True

    def _detector(self, event):
        if not event.host:
            return self.detector
        if event.host not in self.distant:
            self.distant[event.host] = self.detector.another()
        return self.distant[event.host]

    def _inside(self, event, tell):
        if event.host:
            event = event._replace(source="@" + event.host)
        decision = self._detector(event).feed(event)
        if decision is None:
            return False
        self.store.request(self.store.report(decision, None, []), event)
        if tell and decision.action == "alarm":
            self.guard.tell(decision)
        return True

    def happened(self, method, text, tell=True):
        """Something seen in this computer that no log says."""
        with self.lock:
            return self.feed(log.Event(self.name, time.time(), method, text, 0, ""), act=False, tell=tell)

    def flush(self):
        self.store.minutes(self.minutes)
        self.minutes = {}

    def load(self, path):
        """Read what is already in the file. Old attacks are shown, but nobody is blocked for them."""
        state, until = self.logs[path], self.store.read_until(path)
        opener = gzip.open if path.endswith(".gz") else open
        last = until
        read = log.Reader()
        with opener(path, "rt", encoding="utf-8", errors="replace") as f, self.lock, self.store.batch():
            for line in f:
                event = read(line)
                if event is None:
                    state["unread"] += 1
                    continue
                state["read"] += 1
                last = max(last, event.time)
                if event.time > until:
                    self.feed(event, act=False)
            self.flush()
            self.store.read_until(path, last)
            self.detector.decide_again()
        state["last"], state["ready"] = last or None, True
        self.announce()

    def follow(self, path, distant=None):
        """A log of this computer is acted upon. One from another server is only watched: nobody can be blocked from here."""
        state, pending, told, started, until, began = self.logs[path], 0, time.monotonic(), time.time(), 0.0, None
        host, fresh = distant[0] if distant else "", False

        def begin():
            nonlocal until, began
            until = max(self.store.read_until(path), state["last"] or 0)
            state["ready"], began = False, time.monotonic()

        def trouble(text):
            state["error"] = text
            self.announce()

        def settle():
            nonlocal pending, told
            # A quiet log may have nothing to say, but give the connection some time first.
            if distant and not state["ready"] and (began is None or time.monotonic() - began > 15) and not state["error"]:
                state["ready"] = True
                self.announce()
            if pending:
                with self.lock:
                    self.flush()
                    self.store.read_until(path, state["last"] or 0)
                pending, told = 0, time.monotonic()
                self.announce()
            try:
                with self.lock:          # two hands on the same file would lose a block
                    self.guard.expire()
            except (RuntimeError, OSError) as e:
                state["error"] = str(e)

        lines = watch.stream(lambda: watch.command(path)[1], idle=settle, begin=begin, trouble=trouble) if distant \
            else watch.follow(path, idle=settle)
        read = log.Reader(None if distant else path)
        for line in lines:
            event = read(line)
            if event is None:
                state["unread"] += 1
                continue
            if distant:
                state["error"], began = "", None
                if event.time <= until:        # it starts with what we already read
                    continue
                event = event._replace(host=host)
            state["read"] += 1
            state["last"] = event.time
            pending += 1
            fresh, was = not distant or event.time > started, fresh
            with self.lock:
                if distant and fresh and not was:       # as in load(): the past blocked nobody
                    self._detector(event).decide_again()
                self.feed(event, act=fresh and not host, tell=bool(host) and event.time > time.time() - watch.RECENT)
            if time.monotonic() - told > 1:
                settle()

    def run(self):
        def work(path):
            try:
                if distant := watch.command(path):
                    return self.follow(path, distant)
                self.load(path)
                if not path.endswith(".gz"):
                    self.follow(path)
            except (OSError, EOFError, ValueError) as e:
                self.logs[path]["error"] = str(e)
                self.announce()
        for path in self.paths:
            threading.Thread(target=work, args=(path,), daemon=True).start()

        def clean():
            while True:
                self.store.forget(time.time() - self.keep)
                time.sleep(3600)
        threading.Thread(target=clean, daemon=True).start()
        if self.folders:
            threading.Thread(target=self._repeat, args=(self.look, LOOK_EVERY), daemon=True).start()
        if self.programs["on"]:
            threading.Thread(target=self._repeat, args=(self.ask, ASK_EVERY), daemon=True).start()

    @staticmethod
    def _repeat(work, seconds):
        while True:
            work()
            time.sleep(seconds)

    def look(self):
        for root, state in self.folders.items():
            try:
                state["files"], found = self.files.changes(root)
                state["error"] = ""
            except (OSError, ValueError, sqlite3.Error) as e:
                state["error"], found = str(e), []
            with self.lock, self.store.batch():
                for what, path, _ in found:
                    self.happened("FILE", f"{what} {path}")
            state["last"] = time.time()
            if found:
                self.announce()

    def ask(self):
        state = self.programs
        try:
            found = programs.check()
            state["error"] = i18n.t("no_programs") if found is None else ""
        except (OSError, RuntimeError, ValueError, KeyError) as e:
            state["error"], found = str(e), None
        if found is not None:
            before = {(p["name"], c) for p in state["list"] for c in p["exploited"]}
            for p in found:
                if any((p["name"], c) not in before for c in p["exploited"]):
                    self.happened("PROGRAM", f"{p['name']} {p['version']} exploited {' '.join(p['exploited'])}")
            state["list"], state["last"] = found, time.time()
        self.announce()

    # what a person asks for

    def block(self, alert_id, who):
        a = self.store.alert(alert_id)
        if not a or a["source"].startswith("@"):
            return None
        if not self.guard.block:
            return {"applied": False, "why": "observing"}
        with self.lock:
            done = self.guard.apply(Decision(a["source"], time.time(), "block", [], "failed" if a["door"] else ""))
        self.store.note(alert_id, who, "block" if done["applied"] else "refused", done.get("why", ""))
        if done["applied"]:
            self.store.block(alert_id, "on")
        return done

    def unblock(self, source, who):
        with self.lock:
            self.guard.fw.unblock(source)
        for a in self.store.alerts(text=source, limit=1000):
            if a["source"] == source and a["block"] == "on":
                self.store.block(a["id"], "")
                self.store.note(a["id"], who, "unblock")
        self.announce()

    def health(self):
        blocked, error = [], ""
        if self.guard.block:
            try:
                blocked = [{"source": s, "left": left} for s, left in self.guard.fw.blocked()]
            except (RuntimeError, OSError) as e:
                error = str(e)
        return {"version": __version__, "blocking": self.guard.block, "logs": list(self.logs.values()), "blocked": blocked,
                "error": error, "keep": self.keep // 86400, "now": time.time(), "applied": len(self.guard.applied),
                "limit": watch.MAX_PER_HOUR, "allow": [str(n) for n in self.detector.allow],
                "rules": [{"id": r.id, "action": r.action, "technique": r.technique} for r in self.rules],
                "folders": list(self.folders.values()), "programs": self.programs}


def _csv(alerts):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "address", "first", "last", "attack", "tool", "rules", "requests", "state", "owner"])
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    for a in alerts:
        row = [a["id"], a["source"], iso(a["first"]), iso(a["last"]), a["attack"], a["tool"] or "",
               " ".join(r["rule"] for r in a["rules"]), a["requests"], a["state"], a["owner"]]
        # a spreadsheet runs a cell that starts like a formula
        w.writerow([f"'{v}" if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t") else v for v in row])
    return out.getvalue()


def server(engine, port, key):
    sessions, hosts = set(), {f"127.0.0.1:{port}", f"localhost:{port}"}
    listeners = threading.BoundedSemaphore(MAX_LISTENERS)

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version, protocol_version, timeout = "atalaya", "", "HTTP/1.1", 60

        def log_message(self, *_):
            pass

        def answer(self, code, body=b"", kind="application/json", extra=()):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            for k, v in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                         **dict(extra)}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def known(self):
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", "")).get("atalaya")
            except Exception:       # a cookie of another program on this computer may be malformed
                cookie = None
            return bool(cookie) and cookie.value in sessions

        def do_GET(self):
            if self.headers.get("Host") not in hosts:       # a page elsewhere cannot point its own name to this panel
                return self.answer(403)
            url = urlsplit(self.path)
            if url.path in FILES:
                name = FILES[url.path]
                kind = {".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}.get(Path(name).suffix, "text/html")
                return self.answer(200, (UI / name).read_bytes(), kind + "; charset=utf-8")
            q = {k: v[-1] for k, v in parse_qs(url.query).items()}
            if url.path == "/api/words":
                code = q.get("lang") if q.get("lang") in i18n.LANGUAGES else i18n.language()
                words = i18n.words(code)
                words["rules"] = {r.id: r.title for r in engine.rules} | words["rules"]
                return self.answer(200, words)
            if not self.known():
                return self.answer(401)
            try:
                return self.read(url.path, q)
            except (ValueError, OverflowError):
                return self.answer(400)

        def read(self, path, q):
            store, now = engine.store, time.time()
            if path == "/api/alerts" or path == "/api/alerts.csv":
                found = store.alerts(q.get("state", ""), q.get("q", "")[:200], float(q.get("since", 0)), q.get("rule", ""),
                                     q.get("tool", ""), int(q.get("limit", 200)))
                if path.endswith(".csv"):
                    return self.answer(200, _csv(found).encode("utf-8-sig"), "text/csv; charset=utf-8",
                                       {"Content-Disposition": 'attachment; filename="atalaya.csv"'}.items())
                return self.answer(200, found)
            if path.startswith("/api/alert/"):
                found = store.alert(int(path.rsplit("/", 1)[1]))
                return self.answer(200, found) if found else self.answer(404)
            if path == "/api/summary":
                until = float(q.get("until", now))
                return self.answer(200, store.summary(until - min(max(float(q.get("hours", 24)), 0.25), 24 * 366) * 3600, until))
            if path == "/api/health":
                return self.answer(200, engine.health())
            if path == "/api/events":
                return self.events()
            return self.answer(404)

        def events(self):
            if not listeners.acquire(blocking=False):
                return self.answer(503)
            try:
                self.send_response(200)
                for k, v in {**HEADERS, "Content-Type": "text/event-stream", "Cache-Control": "no-store", "Connection": "close"}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.close_connection, seen = True, -1
                while True:
                    with engine.changed:
                        engine.changed.wait_for(lambda: engine.version != seen, timeout=15)
                        seen = engine.version
                    self.wfile.write(f"data: {seen}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(0.25)        # a flood of requests must not become a flood of messages
            except OSError:
                pass
            finally:
                listeners.release()

        def do_POST(self):
            size = self.headers.get("Content-Length", "")
            # Another site cannot send this header without permission, and this server never gives it.
            if self.headers.get("Host") not in hosts or self.headers.get("X-Atalaya") != "1" or not size.isdigit() \
                    or int(size) > MAX_BODY:
                self.close_connection = True
                return self.answer(403)
            try:
                body = json.loads(self.rfile.read(int(size)) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                return self.answer(400)
            text = lambda name: str(body.get(name) or "").strip()
            if self.path == "/api/login":
                if not hmac.compare_digest(text("key").encode(), key.encode()):
                    time.sleep(1)
                    return self.answer(401)
                session = secrets.token_urlsafe(32)
                sessions.add(session)
                return self.answer(200, {}, extra={"Set-Cookie": f"atalaya={session}; HttpOnly; SameSite=Strict; Path=/"}.items())
            if not self.known():
                return self.answer(401)
            who = text("who")[:60] or "?"
            try:
                if self.path == "/api/unblock":
                    engine.unblock(log.source_of(text("source").split("/")[0]), who)
                    return self.answer(200, {})
                if self.path.startswith("/api/alert/"):
                    parts = self.path.split("/")
                    if len(parts) == 5 and parts[4] == "block":
                        done = engine.block(int(parts[3]), who)
                        engine.announce()
                        return self.answer(200, done) if done else self.answer(404)
                    if len(parts) == 4 and engine.store.change(int(parts[3]), who, text("state") or None, text("text")):
                        engine.announce()
                        return self.answer(200, {})
            except ValueError:
                return self.answer(400)
            except (RuntimeError, OSError) as e:
                return self.answer(409, {"why": str(e)})
            return self.answer(404)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            if not isinstance(sys.exc_info()[1], OSError):      # a closed tab is not an error
                super().handle_error(request, client_address)

    return Server(("127.0.0.1", port), Handler)
