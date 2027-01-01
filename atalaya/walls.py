"""Where to block. nftables is the usual one; the others are files in connectors/, and several can be used at once."""
import hashlib
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path

from . import firewall
from .connect import Spec, basic, fill, fill_url, request
from .i18n import t


def _replace(path, text):
    new = path.with_name(path.name + ".new")
    new.write_text(text, encoding="utf-8")
    os.replace(new, path)


class Wall:
    """One place that blocks. It remembers what it blocked, because most of them do not forget on their own."""

    def __init__(self, spec, clock=time.time, run=subprocess.run, opener=None):
        self.spec, self.c, self.clock, self._run, self.opener = spec, spec.does, clock, run, opener
        self.door = self.c.get("door", False)              # does it also close the port of SSH?
        self.file = Path(spec.value) if self.c.get("kind") == "file" else None
        # Two zones of Cloudflare are two walls: what one blocked says nothing about the other.
        which = hashlib.sha256(json.dumps([spec.value, sorted(spec.options.items())]).encode()).hexdigest()[:8]
        self.state = Path(str(self.file) + ".json") if self.file else Path(os.environ.get("ATALAYA_STATE", ""), f"atalaya.{spec.name}.{which}.json")

    def _read(self):
        try:
            return json.loads(self.state.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _live(self, everything=False):
        now = self.clock()
        return {s: b for s, b in self._read().items() if everything or b["until"] > now}

    def _keep(self, blocked):
        _replace(self.state, json.dumps(blocked))

    def _data(self, source, seconds=0, **more):
        ip = ipaddress.ip_network(source)
        return {**self.spec.options, "value": self.spec.value, "key": self.spec.key, "basic": basic(self.spec.options, self.spec.key),
                "range": str(ip), "source": source, "seconds": int(seconds),
                "minutes": -(-int(seconds) // 60), "address": str(ip.network_address), "family": "ipv6" if ip.version == 6 else "ipv4",
                "v": ip.version, "target": "ip_range" if ip.num_addresses > 1 else "ip", **more}

    def command(self, words):
        r = self._run(words, text=True, capture_output=True, stdin=subprocess.DEVNULL)
        if r.returncode:
            raise RuntimeError(f"{self.spec.name}: {(r.stderr or r.stdout or '').strip()[-300:]}")
        return r.stdout

    def commands(self, name, data=None):
        for words in self.c.get(name, ()):
            self.command([str(x) for x in fill(words, data or {"value": self.spec.value, **self.spec.options})])

    # a file that the server reads

    def _write(self, blocked):
        c = self.c
        body = "".join(fill(c["line"], self._data(s)) + "\n" for s in blocked)
        text = c.get("head", "") + body + c.get("tail", "") if body else c.get("empty", c.get("head", "") + c.get("tail", ""))
        old = self.file.read_text(encoding="utf-8") if self.file.exists() else None
        if text != old:
            _replace(self.file, text)
            try:
                if old is not None or body:
                    self.commands("check")
                    self.commands("reload")
            except (RuntimeError, OSError):
                _replace(self.file, old or "")          # a site that does not start is worse than an attacker
                raise
        self._keep(blocked)

    # what everybody asks for

    def setup(self):
        self.commands("setup")
        if self.file:
            self._write(self._live())

    def block(self, source, seconds, login=False):
        if self.c.get("only") and ipaddress.ip_network(source).version != self.c["only"]:
            raise RuntimeError(f"{self.spec.name}: IPv{self.c['only']}, {source}?")
        blocked, until = self._live(everything=not self.file), int(self.clock() + seconds)
        if self.file:
            return self._write(blocked | {source: {"until": until}})
        entry, d = {"until": until}, self._data(source, seconds)
        if self.c["kind"] == "http":
            if source in blocked:
                entry["id"] = blocked[source]["id"]
            else:
                answer = json.loads(self._ask("add", d))
                for part in self.c["add"]["id"].split("/"):
                    answer = answer[part]
                entry["id"] = answer
        elif self.c["kind"] == "aws":
            self._aws(add=source)
        else:
            self.commands("block_door" if login and "block_door" in self.c else "block", d)
            entry["door"] = login or blocked.get(source, {}).get("door", False)
        self._keep(blocked | {source: entry})

    def _open(self, source, entry):
        d = self._data(source, id=entry.get("id", ""))
        if self.c["kind"] == "http":
            try:
                self._ask("remove", d)
            except OSError as e:
                if "HTTP 404" not in str(e):         # somebody removed it by hand
                    raise
        elif self.c["kind"] == "aws":
            self._aws(remove=source)
        else:
            self.commands("unblock", d)
            if entry.get("door"):
                self.commands("unblock_door", d)

    def _ask(self, name, d):
        c = self.c[name]
        body = json.dumps(fill(c["body"], d)).encode() if "body" in c else None
        headers = {"Content-Type": "application/json", **fill(self.c.get("headers", {}), d)}
        return request(c["method"], fill_url(c["url"], d), headers, body, self.opener, (self.spec.key,))

    def _aws(self, add=None, remove=None):
        """AWS only takes the whole list. What other people wrote in it is kept."""
        name, _, rest = self.spec.value.partition("/")
        where = ["--name", name, "--id", rest, "--scope", self.spec.options.get("scope", "REGIONAL")]
        if region := self.spec.options.get("region"):
            where += ["--region", region]
        now = json.loads(self.command(["aws", "wafv2", "get-ip-set", *where, "--output", "json"]))
        found, version = set(now["IPSet"]["Addresses"]), now["IPSet"]["IPAddressVersion"]
        for source, change in ((add, found.add), (remove, found.discard)):
            if source:
                net = ipaddress.ip_network(source)
                if version != f"IPV{net.version}":
                    if add:
                        raise RuntimeError(f"{self.spec.name}: {name} is only for {version}")
                    return
                change(str(net))
        words = ["aws", "wafv2", "update-ip-set", *where, "--lock-token", now["LockToken"], "--output", "json", "--addresses"]
        self.command(words + (sorted(found) or ["[]"]))

    def expire(self):
        everything, live = self._read(), self._live()
        if everything == live:
            return
        if self.file:
            return self._write(live)
        error = None
        for source in set(everything) - set(live):
            try:
                if not self.c.get("forgets"):
                    self._open(source, everything[source])
            except (RuntimeError, OSError) as e:
                error = e
                if everything[source]["until"] + 86400 > self.clock():
                    live[source] = everything[source]      # try again later
        self._keep(live)
        if error:
            raise error

    def unblock(self, source):
        blocked = self._live(everything=not self.file)
        if source not in blocked:
            raise RuntimeError(f"{self.spec.name}: {source}?")
        entry = blocked.pop(source)
        if self.file:
            return self._write(blocked)
        self._open(source, entry)
        self._keep(blocked)

    def unblock_all(self):
        if self.file:
            return self._write({})
        for source in list(self._read()):
            self.unblock(source)

    def blocked(self):
        now = int(self.clock())
        return [(s, b["until"] - now) for s, b in self._live().items()]


class Walls:
    """Several at once. It blocks if one of them can, and says which one could not."""

    def __init__(self, walls):
        self.walls = walls

    def _all(self, work):
        errors = []
        for wall in self.walls:
            try:
                work(wall)
            except (RuntimeError, OSError) as e:
                errors.append(str(e))
        if len(errors) == len(self.walls):
            raise RuntimeError("; ".join(errors))
        return errors

    def setup(self):
        for wall in self.walls:
            wall.setup()

    def block(self, source, seconds, login=False):
        """Returns what was left open, as a text."""
        closed = []

        def work(wall):
            wall.block(source, seconds, login)
            closed.append(wall)
        errors = self._all(work)
        if login and not any(w is firewall or w.door for w in closed):
            errors.append(t("nginx_login"))
        return "; ".join(errors)

    def unblock(self, source):
        self._all(lambda wall: wall.unblock(source))

    def unblock_all(self):
        self._all(lambda wall: wall.unblock_all())

    def expire(self):
        errors = []
        for wall in self.walls:
            if wall is not firewall:
                try:
                    wall.expire()
                except (RuntimeError, OSError) as e:
                    errors.append(str(e))
        if errors:
            raise RuntimeError("; ".join(errors))

    def blocked(self):
        found = {}
        self._all(lambda wall: found.update({s: max(left, found.get(s, 0)) for s, left in wall.blocked()}))
        return list(found.items())


def build(specs, **how):
    """nftables alone when nothing is asked."""
    if not specs:
        return firewall
    return Walls([firewall if s == "nftables" else Wall(Spec(s, "block"), **how) for s in specs])
