"""Block inside nginx, with a file of 'deny' lines. Useful behind a proxy, where a firewall only sees the proxy."""
import os
import subprocess
import time
from pathlib import Path

from .i18n import t


class Nginx:
    def __init__(self, path, clock=time.time, run=subprocess.run):
        self.path, self.clock, self.run = Path(path), clock, run

    def _read(self):
        found = {}
        for line in self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else ():
            if line.startswith("deny "):
                source, _, until = line[5:].partition("; # until ")
                found[source] = int(until)
        return found

    def _write(self, blocked):
        text = "# Written by Atalaya. Do not edit.\n" + "".join(f"deny {s}; # until {t}\n" for s, t in blocked.items())
        old = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
        if text == old:
            return
        self._replace(text)
        for command in (["nginx", "-t"], ["nginx", "-s", "reload"]):
            r = self.run(command, text=True, capture_output=True)
            if r.returncode:
                self._replace(old)     # a site that does not start is worse than an attacker
                raise RuntimeError(f"nginx: {r.stderr.strip()[-300:]}")

    def _replace(self, text):
        new = self.path.with_name(self.path.name + ".new")
        new.write_text(text, encoding="utf-8")
        os.replace(new, self.path)

    def _live(self):
        return {s: t for s, t in self._read().items() if t > self.clock()}

    def setup(self):
        if not self.path.exists():
            self._replace("# Written by Atalaya. Do not edit.\n")
        self._write(self._live())

    def block(self, source, seconds, login=False):
        if login:
            raise RuntimeError(t("nginx_login"))
        self._write(self._live() | {source: int(self.clock() + seconds)})

    def expire(self):
        """nginx does not forget on its own, so the watcher calls this from time to time."""
        self._write(self._live())

    def unblock(self, source):
        live = self._live()
        if live.pop(source, None) is None:
            raise RuntimeError(f"nginx: {source} is not in {self.path}")
        self._write(live)

    def unblock_all(self):
        self._write({})

    def blocked(self):
        return [(s, t - int(self.clock())) for s, t in self._live().items()]
