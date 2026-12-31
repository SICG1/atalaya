"""A web panel for the people who watch. It listens only on this computer and asks for a key."""
import csv
import gzip
import hmac
import io
import json
import secrets
import sys
import threading
import time
from collections import deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, i18n, log, tools, watch
from .detector import Decision

UI = Path(__file__).with_name("ui")
FILES = {"/": "index.html", "/panel.css": "panel.css", "/panel.js": "panel.js", "/icon.svg": "icon.svg"}
BEFORE = 20                   # requests of each address kept in case it becomes an alert
REMEMBERED = 5000             # addresses
MAX_BODY = 65536
MAX_LISTENERS = 50
HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
           "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                      "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}


class Engine:
    """Reads the logs and turns decisions into alerts."""

    def __init__(self, store, detector, guard, paths, keep_days=90):
        self.store, self.detector, self.guard, self.paths, self.keep = store, detector, guard, paths, keep_days * 86400
        self.rules = [*detector.agent_patterns, *detector.patterns, *detector.counting]
        self.lock = threading.RLock()           # the detector is not made for two threads
        self.recent, self.live, self.minutes = {}, {}, {}
        self.logs = {p: {"path": p, "read": 0, "unread": 0, "last": None, "error": "", "ready": False} for p in paths}
        self.version, self.changed = 0, threading.Condition()

    def announce(self):
        with self.changed:
            self.version += 1
            self.changed.notify_all()

    def feed(self, event, act=True):
        """Returns True when an alert was opened or changed."""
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
        decision = self.detector.feed(event)
        if decision is None:
            return bool(alert_id)
        before = [] if alert_id else list(self.recent.pop(event.source, ()))
        alert_id = self.store.report(decision, tools.identify(event.agent), before)
        self.live[event.source] = (alert_id, event.time)
        if len(self.live) > REMEMBERED:
            del self.live[next(iter(self.live))]
        if act and decision.action == "block":
            record = self.guard.handle(decision)
            if record and record["applied"]:
                self.store.block(alert_id, "on")
                self.store.note(alert_id, "Atalaya", "block")
            elif record and self.guard.block:
                self.store.note(alert_id, "Atalaya", "refused", record["why"])
        return True

    def flush(self):
        self.store.minutes(self.minutes)
        self.minutes = {}

    def load(self, path):
        """Read what is already in the file. Old attacks are shown, but nobody is blocked for them."""
        state, until = self.logs[path], self.store.read_until(path)
        opener = gzip.open if path.endswith(".gz") else open
        last = until
        with opener(path, "rt", encoding="utf-8", errors="replace") as f, self.lock, self.store.batch():
            for line in f:
                event = log.parse(line)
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

    def follow(self, path):
        state, pending, told = self.logs[path], 0, time.monotonic()

        def settle():
            nonlocal pending, told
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

        for line in watch.follow(path, pause=0.1, idle=settle):
            event = log.parse(line)
            if event is None:
                state["unread"] += 1
                continue
            state["read"] += 1
            state["last"] = event.time
            pending += 1
            with self.lock:
                self.feed(event)
            if time.monotonic() - told > 1:
                settle()

    def run(self):
        def work(path):
            try:
                self.load(path)
                if not path.endswith(".gz"):
                    self.follow(path)
            except (OSError, EOFError) as e:
                self.logs[path]["error"] = str(e)
                self.announce()
        for path in self.paths:
            threading.Thread(target=work, args=(path,), daemon=True).start()

        def clean():
            while True:
                self.store.forget(time.time() - self.keep)
                time.sleep(3600)
        threading.Thread(target=clean, daemon=True).start()

    # what a person asks for

    def block(self, alert_id, who):
        a = self.store.alert(alert_id)
        if not a:
            return None
        if not self.guard.block:
            return {"applied": False, "why": "observing"}
        with self.lock:
            done = self.guard.apply(Decision(a["source"], time.time(), "block", []))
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
                "rules": [{"id": r.id, "action": r.action} for r in self.rules]}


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
