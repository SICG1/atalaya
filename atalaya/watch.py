"""Follow a log and act. By default it only tells; blocking has to be asked for."""
import contextlib
import ipaddress
import json
import os
import queue
import re
import shlex
import subprocess
import sys
import threading
import time
from collections import deque

from . import firewall, log
from .i18n import t

FIRST_BLOCK = 3600        # one hour; each repetition multiplies it
REPEAT = 4
LONGEST_BLOCK = 86400
CLEAN_EVERY = 30          # seconds between looks at the blocks that nginx must forget
MAX_PER_HOUR = 20         # a mistake must not lock out the whole site
# A private address is a proxy, a balancer or a colleague: blocking it could leave everybody outside.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def follow(path, stop=lambda: False, pause=0.02, idle=lambda: None):
    """Yield new lines, also after the log is rotated or truncated. Calls idle() while there is nothing to read."""
    f, partial = open(path, encoding="utf-8", errors="replace"), ""
    f.seek(0, os.SEEK_END)
    rotated = 0
    try:
        while not stop():
            chunk = f.readline()
            if chunk:
                partial += chunk
                if partial.endswith("\n"):
                    yield partial
                    partial = ""
                continue
            try:
                now = os.stat(path)
                changed = now.st_ino != os.fstat(f.fileno()).st_ino or now.st_size < f.tell()
            except FileNotFoundError:
                changed = False
            rotated = rotated + 1 if changed else 0
            if rotated > 50:       # the server keeps writing to the old file for a moment
                rotated = 0
                f.close()
                f, partial = open(path, encoding="utf-8", errors="replace"), ""
            else:
                idle()
                time.sleep(pause)
    finally:
        f.close()


JOURNAL = "journal:"          # the system log of servers that do not write it to a file
LINES = 20000                 # of the past, when the log arrives through a command
RECENT = 300                  # seconds; what happened before is not announced again


def command(path, lines=LINES):
    """The server and the command that reads a log that is not a file here, or None."""
    remote = re.fullmatch(r"ssh://((?:[\w.-]+@)?[\w][\w.-]*)/(.+)", path)
    if remote:
        host, rest = remote.groups()
        if host.startswith("-"):           # ssh would take it as an option
            raise ValueError(path)
        name = host.rpartition("@")[2]
        where = shlex.join(_journal(lines)) if rest == JOURNAL else f"tail -n {lines} -F -- {shlex.quote('/' + rest)}"
        return name, ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", host, where]
    return ("", _journal(lines)) if path == JOURNAL else None


def _journal(lines):
    return ["journalctl", "-q", "-f", "-n", str(lines), "-o", "json",
            "--output-fields=SYSLOG_IDENTIFIER,_COMM,_UID,_HOSTNAME,MESSAGE"]


def stream(start, stop=lambda: False, pause=0.02, idle=lambda: None, begin=lambda: None, trouble=lambda text: None, wait=5):
    """Yield the lines of a command that never ends. If it ends, start it again. start() gives the command."""
    while not stop():
        begin()
        argv, lines, errors = start(), queue.Queue(10000), []
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="replace")

        def read(p=p, lines=lines):
            for line in p.stdout:
                lines.put(line)
            lines.put(None)

        def complain(p=p, errors=errors):
            for line in p.stderr:
                errors[:] = [*errors, line.strip()][-3:]
        workers = [threading.Thread(target=work, daemon=True) for work in (read, complain)]
        for worker in workers:
            worker.start()
        try:
            while not stop():
                try:
                    line = lines.get(timeout=pause)
                except queue.Empty:
                    idle()
                    continue
                if line is None:
                    break
                yield line
        finally:
            p.kill()
            while workers[0].is_alive():       # it may be waiting for room
                with contextlib.suppress(queue.Empty):
                    lines.get(timeout=0.05)
            workers[1].join(1)
            p.wait()
            p.stdout.close()
            p.stderr.close()
        if not stop():
            trouble(" ".join(errors) or f"{argv[0]}: {p.returncode}")
            until = time.monotonic() + wait
            while time.monotonic() < until and not stop():
                idle()
                time.sleep(pause)


class Guard:
    """Decides if a 'block' decision may really be applied."""

    def __init__(self, detector, block, out=sys.stdout, clock=time.time, fw=firewall, notify=None):
        self.detector, self.block, self.out, self.clock, self.fw = detector, block, out, clock, fw
        self.notify = notify
        self.history = {}
        self.applied = deque()
        self.cleaned = 0.0

    def handle(self, decision):
        record = {"time": int(decision.time), "source": decision.source, "action": decision.action,
                  "reasons": decision.reasons}
        if decision.action == "alarm":
            self.tell(decision)
        if decision.action == "block":
            if self.block and not decision.login and self._already(decision.source):
                self.detector.retry_soon(decision.source)
                return None            # nginx keeps logging who is blocked; it must not spend the hourly limit
            record |= self.apply(decision) if self.block else {"applied": False, "why": t("observing")}
            if self.block and not record["applied"]:
                self.detector.retry_soon(decision.source)
            if record["applied"] is self.block or decision.login == "entered":
                self.tell(decision, "" if record["applied"] else f" ({record['why']})")
        print(json.dumps(record, ensure_ascii=True), file=self.out, flush=True)
        return record

    def tell(self, decision, more=""):
        if self.notify:
            self.notify(f"Atalaya: {decision.source.lstrip('@')} - " + "; ".join(r["title"] for r in decision.reasons) + more)

    def _already(self, source):
        try:
            return hasattr(self.fw, "expire") and source in dict(self.fw.blocked())
        except OSError:
            return False

    def expire(self):
        """nginx does not forget its blocks on its own, so look at them from time to time."""
        if self.block and hasattr(self.fw, "expire") and time.time() - self.cleaned > CLEAN_EVERY:
            self.cleaned = time.time()
            self.fw.expire()

    def apply(self, d):
        now = self.clock()
        while self.applied and now - self.applied[0] > 3600:
            self.applied.popleft()
        if self.detector.allowed(d.source):       # a person can ask to block any address
            return {"applied": False, "why": "allowed"}
        net = ipaddress.ip_network(d.source)
        if any(net.version == n.version and net.subnet_of(n) for n in INTERNAL):
            return {"applied": False, "why": t("internal")}
        if len(self.applied) >= MAX_PER_HOUR:
            return {"applied": False, "why": t("cap", n=MAX_PER_HOUR)}
        times = self.history.get(d.source, 0)
        seconds = min(FIRST_BLOCK * REPEAT**times, LONGEST_BLOCK)
        try:
            self.fw.block(d.source, seconds, **({"login": True} if d.login else {}))
        except (RuntimeError, OSError) as e:
            return {"applied": False, "why": str(e)}
        self.history[d.source] = times + 1
        self.applied.append(now)
        return {"applied": True, "seconds": seconds}


def run(path, guard):
    unread = 0

    def clean():
        try:
            guard.expire()
        except (RuntimeError, OSError) as e:
            print(f"atalaya: {e}", file=sys.stderr)

    distant, last, until = command(path), 0.0, 0.0

    def begin():
        nonlocal until
        until = last
    # Only what is new; after a cut, also what was written meanwhile.
    lines = stream(lambda: command(path, LINES if last else 0)[1], idle=clean, begin=begin, trouble=lambda e: print(f"atalaya: {e}", file=sys.stderr)) if distant \
        else follow(path, idle=clean)
    for line in lines:
        clean()
        event = log.parse(line)
        if event and distant:
            last = max(last, event.time)
            if event.time < until:          # the command starts with what is already in the log
                continue
        if event is None:
            unread += 1
            if unread in (1, 100, 10000):
                print("atalaya: " + t("unread", n=unread), file=sys.stderr)
        decision = event and guard.detector.feed(event)
        if decision:
            guard.handle(decision)
