"""Connectors: whom to tell and where to block. Each one is a file in connectors/, so adding another needs no code."""
import base64
import hashlib
import json
import os
import queue
import re
import smtplib
import socket
import ssl
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.request
from email.message import EmailMessage
from functools import lru_cache
from importlib import resources
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from . import __version__

HOLE = re.compile(r"\{(\w+)\}")
SECRET = re.compile(r"\{(?:key|basic)\}")
LOCAL = ("localhost", "127.0.0.1", "::1")
SYSLOG = {"udp": 514, "tcp": 514, "tls": 6514}
WAITS = (2, 15)                  # seconds before trying again what the other side could not take


@lru_cache(1)
def load():
    found = {}
    for f in sorted((resources.files(__package__) / "connectors").iterdir(), key=lambda f: f.name):
        if f.name.endswith(".toml"):
            found[f.name[:-5]] = tomllib.loads(f.read_text(encoding="utf-8"))
    return found


class Spec:
    """What the person writes: "name", "name=value" or "name=value#option=x&other". Secrets come from the environment."""

    def __init__(self, text, does, connectors=None):
        name, _, value = text.partition("=")
        if does == "tell" and "://" in name:                    # just an address: a chat, or any other program
            host = urlsplit(text).hostname or ""
            name, value = "discord" if host == "discord.com" or host.endswith(".discord.com") else "webhook", text
        self.name, self.does = name, (connectors or load()).get(name, {})
        if self.does.get("does") != does:
            raise ValueError(f"{name}: unknown. See: atalaya connectors")
        variable = "ATALAYA_" + re.sub(r"\W", "_", name).upper()
        value, _, options = (value or os.environ.get(variable) or self.does.get("value", "")).partition("#")
        self.options = {**self.does.get("options", {}), **dict(parse_qsl(options, keep_blank_values=True))}
        self.value, self.key = value.rstrip("/") if "://" in value else value, os.environ.get(variable + "_KEY", "")
        missing = [f"#{n}=" for n in self.does.get("needs", ()) if n != "key" and not self.options.get(n)]
        if "key" in self.does.get("needs", ()) and not self.key:
            missing.append(variable + "_KEY")
        if not self.value and self.does.get("example", "").startswith(name + "="):
            missing.insert(0, name + "=")
        if missing:
            raise ValueError(f"{name}: {', '.join(missing)}? {self.does['example']}")


def basic(options, key):
    return base64.b64encode((f"{options['user']}:{key}" if options.get("user") else key).encode()).decode()


def fill(shape, data):
    """Put the data in the holes. A text that is only one hole becomes the value itself: a number stays a number."""
    if isinstance(shape, dict):
        return {fill(k, data): fill(v, data) for k, v in shape.items()}
    if isinstance(shape, list):
        return [fill(v, data) for v in shape]
    if not isinstance(shape, str):
        return shape
    whole = HOLE.fullmatch(shape)
    return data[whole[1]] if whole else HOLE.sub(lambda m: str(data[m[1]]), shape)


def fill_url(shape, data):
    """What fills an address cannot add folders or questions to it, except the address that the person gave."""
    return HOLE.sub(lambda m: str(data[m[1]]) if m[1] == "value" else quote(str(data[m[1]]), safe=":"), shape)


class _Stay(urllib.request.HTTPRedirectHandler):
    """A redirection would carry the key to another server."""

    def redirect_request(self, *a):
        return None


def request(method, url, headers, body, opener=None, secrets=()):
    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL):
        raise ValueError(f"{parts.scheme}://{parts.hostname}: it needs https")
    r = urllib.request.Request(url, body, {"User-Agent": "atalaya/" + __version__, **headers}, method=method)
    try:
        with (opener or urllib.request.build_opener(_Stay).open)(r, timeout=15) as answer:
            return answer.read(1 << 20)
    except urllib.error.HTTPError as e:
        with e:
            text = " ".join(e.read(400).decode(errors="replace").split())
        for secret in filter(None, secrets):
            text = text.replace(secret, "***")
        error = OSError(f"HTTP {e.code} {text[:200]!a}")
        error.again = e.code == 429 or e.code >= 500
        raise error from None


def alert(source, action, reasons, when=None, applied=False, tool="", server="", message="", seconds=0):
    """What is told. "entered" and "alarm" are the worst: somebody may already be inside."""
    when = when or time.time()
    level = "critical" if action in ("alarm", "entered") else "high" if action == "block" else "info"
    return {"time": int(when), "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when)), "source": source.lstrip("@"),
            "server": server or socket.gethostname(), "action": action, "severity": level, "blocked": applied, "seconds": seconds,
            "tool": tool, "message": message, "product": "Atalaya", "version": __version__,
            "reasons": [{k: r[k] for k in ("rule", "title", "evidence", "technique") if k in r} for r in reasons]}


def cef(a):
    """The format that ArcSight, QRadar, Sentinel, FortiSIEM and others read in the system log."""
    head = lambda x: re.sub(r"[\r\n]", " ", str(x)).replace("\\", "\\\\").replace("|", "\\|")
    value = lambda x: str(x).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")
    ip, first = a["source"].partition("/")[0], (a["reasons"] or [{}])[0]
    where = {"c6a2": ip, "c6a2Label": "Source IPv6 Address"} if ":" in ip else {"src": ip} if re.fullmatch(r"[\d.]+", ip) else {"shost": ip}
    more = {"rt": a["time"] * 1000, **where, "dvchost": a["server"], "act": "blocked" if a["blocked"] else a["action"],
            "cs1Label": "rules", "cs1": " ".join(r.get("rule", "") for r in a["reasons"]), "cs2Label": "techniques",
            "cs2": " ".join(r["technique"] for r in a["reasons"] if r.get("technique")), "cs3Label": "tool", "cs3": a["tool"],
            "msg": "; ".join(f"{r['title']}: {r.get('evidence', '')}" for r in a["reasons"])[:1000]}
    return "|".join(["CEF:0", "Atalaya", "Atalaya", __version__, head(first.get("rule", "AT")), head(first.get("title", a["message"])),
                     {"critical": "10", "high": "8", "info": "3"}[a["severity"]], " ".join(f"{k}={value(v)}" for k, v in more.items() if v != "")])


def data(a, spec):
    """Everything that a connector may put in its holes."""
    rules, day = [r.get("rule", "") for r in a["reasons"]], a["time"] // 86400
    return {**spec.options, **a, "value": spec.value, "key": spec.key, "basic": basic(spec.options, spec.key), "alert": a,
            "ip": a["source"].partition("/")[0], "short": a["message"][:130], "json": json.dumps(a, ensure_ascii=False), "cef": cef(a),
            "title": "; ".join(r["title"] for r in a["reasons"]) or a["message"], "rules": rules, "ms": a["time"] * 1000,
            "ns": str(a["time"] * 10**9), "level": spec.does.get("levels", {}).get(a["severity"], a["severity"]),
            "techniques": [r["technique"] for r in a["reasons"] if r.get("technique")],
            # The same attacker with the same signs on the same day is one case, not a hundred.
            "case": hashlib.sha256(f"{a['server']} {a['source']} {a['action']} {rules} {day}".encode()).hexdigest()[:24],
            "id": hashlib.sha256(json.dumps(a, sort_keys=True).encode()).hexdigest()[:24]}


def _http(spec, d, opener=None):
    c, headers = spec.does, {}
    body = fill(c["body"], d)
    if c.get("format") == "form":
        headers["Content-Type"], raw = "application/x-www-form-urlencoded", urlencode(body).encode()
    else:
        headers["Content-Type"], raw = "application/json", json.dumps(body).encode()
    headers |= {k: fill(v, d) for k, v in c.get("headers", {}).items() if spec.key or not SECRET.search(v)}
    if any(ord(x) < 32 for v in headers.values() for x in v):
        raise ValueError(f"{spec.name}: a header cannot have more than one line")
    request(c.get("method", "POST"), fill_url(c["url"], d), headers, raw, opener, (spec.key,))


def _syslog(spec, d, opener=None):
    parts = urlsplit(spec.value)
    if parts.scheme not in SYSLOG or not parts.hostname:
        raise ValueError(spec.does["example"])
    level = {"critical": 2, "high": 4, "info": 6}[d["severity"]]
    text = d["json"] if spec.options.get("format") == "json" else d["cef"]
    line = f"<{10 * 8 + level}>1 {d['date']} {re.sub(r'[^!-~]', '', d['server'])[:255] or '-'} atalaya - - - {text}".encode()
    address = (parts.hostname, parts.port or SYSLOG[parts.scheme])
    if parts.scheme == "udp":
        family, _, _, _, where = socket.getaddrinfo(*address, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.sendto(line[:8000].decode(errors="ignore").encode(), where)
        return
    with socket.create_connection(address, 15) as s:
        if parts.scheme == "tcp":
            s.sendall(line + b"\n")
        else:
            with ssl.create_default_context().wrap_socket(s, server_hostname=parts.hostname) as safe:
                safe.sendall(b"%d %s" % (len(line), line))


def _email(spec, d, opener=None):
    parts = urlsplit(spec.value)
    if parts.scheme not in ("smtp", "smtps") or not parts.hostname:
        raise ValueError(spec.does["example"])
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = spec.options.get("from") or spec.options["to"].split(",")[0], spec.options["to"], d["message"][:150]
    m.set_content("\n".join([d["message"], "", *(f"{r['rule']}  {r['title']}\n    {r['evidence']!a}" for r in d["reasons"]), "", d["date"], d["server"]]))
    context = ssl.create_default_context()
    if parts.scheme == "smtps":
        server = smtplib.SMTP_SSL(parts.hostname, parts.port or 465, timeout=15, context=context)
    else:
        server = smtplib.SMTP(parts.hostname, parts.port or 587, timeout=15)
    with server:
        if parts.scheme == "smtp" and parts.hostname not in LOCAL:
            server.starttls(context=context)              # never the key, nor the attack, in plain text
        if spec.options.get("user"):
            server.login(spec.options["user"], spec.key)
        server.send_message(m)


SENDERS = {"http": _http, "syslog": _syslog, "email": _email}


class Teller:
    """Tells one place. The network must never slow down the watcher."""

    def __init__(self, text, opener=None, waits=WAITS, connectors=None, log=lambda text: print(text, file=sys.stderr)):
        self.spec, self.opener, self.waits, self.log = Spec(text, "tell", connectors), opener, waits, log
        self.everything = "all" in self.spec.options           # also what only deserves a look
        if self.spec.does.get("kind", "http") == "http":
            parts = urlsplit(self.spec.value)
            if parts.scheme != "https" and parts.hostname not in LOCAL:
                raise ValueError(f"{self.spec.name}: it needs an https address")
        self.waiting = queue.Queue(maxsize=1000)
        threading.Thread(target=self._work, daemon=True).start()

    def send(self, a):
        SENDERS[self.spec.does.get("kind", "http")](self.spec, data(a, self.spec), self.opener)

    def __call__(self, a):
        if a["severity"] == "info" and not self.everything:
            return
        if self.spec.does.get("addresses") and not re.fullmatch(r"[\d.]+|[\da-f:]+/\d+", a["source"]):
            return                         # it is about a server, not about an address
        try:
            self.waiting.put_nowait(a)
        except queue.Full:
            pass                           # the attack is already logged and blocked; a lost message is not a reason to stop

    def _work(self):
        while True:
            a = self.waiting.get()
            for wait in (*self.waits, None):
                try:
                    self.send(a)
                    break
                except (OSError, ValueError, smtplib.SMTPException) as e:
                    if wait is None or not getattr(e, "again", not isinstance(e, ValueError)):
                        self.log(f"atalaya: {self.spec.name}: {e}")
                        break
                    time.sleep(wait)
            self.waiting.task_done()


class Tellers(list):
    def __call__(self, a):
        for tell in self:
            tell(a)
