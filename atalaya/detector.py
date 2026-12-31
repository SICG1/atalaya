"""Turn requests into decisions. A decision always says why."""
import ipaddress
import re
from dataclasses import dataclass, field

WINDOW = 600        # seconds that a signal is remembered
FAMILIES = 2        # signals of this many different families, together, mean an attack
SEARCHING = {"secrets", "admin-surfaces", "automation"}  # all three: a dictionary of hidden pages is being tried
FAILED = (400, 401, 403, 404, 405)
# One site runs one of these, so asking for several that are missing is guessing.
TECHNOLOGY = re.compile(r"\.(?:(php\d?|phtml)|(aspx?|ashx|asmx)|(jspx?|do|action)|(cgi|pl)|(cfm))(?:[/;]|$)", re.IGNORECASE)
MAX_ITEMS = 500     # per source, so one client cannot fill the memory
MAX_SOURCES = 50000 # and neither can many


@dataclass
class Decision:
    source: str
    time: float
    action: str
    reasons: list


@dataclass
class _State:
    last: float = 0.0
    signals: dict = field(default_factory=dict)   # rule id -> (time, family, evidence)
    counters: dict = field(default_factory=dict)  # counter -> {value: time}
    blocked_at: float = float("-inf")
    told: dict = field(default_factory=dict)      # rule id -> time of the last notice


class Detector:
    def __init__(self, rules, allow=()):
        self.patterns = [r for r in rules if not r.counter]
        self.counting = [r for r in rules if r.counter]
        self.allow = [ipaddress.ip_network(n, strict=False) for n in allow]
        self.state = {}
        self._next_cleanup = 0.0

    def allowed(self, source):
        net = ipaddress.ip_network(source)
        if net.is_loopback or net.is_link_local:
            return True
        return any(net.version == a.version and net.overlaps(a) for a in self.allow)

    def feed(self, e):
        if self.allowed(e.source):
            return None
        self._cleanup(e.time)
        if e.source not in self.state and len(self.state) >= MAX_SOURCES:
            del self.state[next(iter(self.state))]
        s = self.state.pop(e.source, None) or _State()
        self.state[e.source] = s       # keep the dictionary ordered by last use
        s.last = e.time

        for r in self.patterns:
            m = r.pattern.search(getattr(e, r.field))
            if m:
                s.signals[r.id] = (e.time, r.family, r, m.group(0)[:80])
                self._count(s, "suspicious_paths", e.path, e.time)
        if e.status in FAILED:
            page = e.path.partition("?")[0]
            self._count(s, "failed_paths", page, e.time)
            technology = TECHNOLOGY.search(page)
            if technology:
                self._count(s, "technologies", technology.lastindex, e.time)
        self._count(s, "agents", e.agent, e.time)
        for r in self.counting:
            seen = s.counters.get(r.counter, {})
            if len(seen) >= r.threshold:
                n = sum(abs(e.time - t) <= r.window for t in seen.values())
                if n >= r.threshold:
                    s.signals[r.id] = (e.time, r.family, r, f"{n} in {r.window} s")
                    self._count(s, "suspicious_paths", None, e.time)
        return self._decide(e, s)

    @staticmethod
    def _count(s, name, value, time):
        seen = s.counters.setdefault(name, {})
        value = hash(value)            # a long path must not cost memory
        seen.pop(value, None)          # keep the dictionary ordered by last use
        seen[value] = time
        if len(seen) > MAX_ITEMS:
            del seen[next(iter(seen))]

    def _decide(self, e, s):
        live = {k: v for k, v in s.signals.items() if abs(e.time - v[0]) <= WINDOW}
        s.signals = live
        if not live:
            return None
        strong = [v for v in live.values() if v[2].action == "block"]
        if strong or self._combined(live.values(), s, e.time):
            if abs(e.time - s.blocked_at) <= WINDOW:
                return None
            s.blocked_at = e.time
            return Decision(e.source, e.time, "block", self._reasons(strong or live.values()))
        new = [v for k, v in live.items() if abs(e.time - s.told.get(k, float("-inf"))) > WINDOW]
        if not new or abs(e.time - s.blocked_at) <= WINDOW:
            return None
        s.told.update((v[2].id, e.time) for v in new)
        return Decision(e.source, e.time, "observe", self._reasons(new))

    @staticmethod
    def _combined(signals, s, now):
        """Different kinds of signal, one of them an attack, and not all in one request.

        A page on another site can make an innocent browser send one bad request, so one is never enough.
        """
        families = {v[1] for v in signals}
        paths = [t for t in s.counters["suspicious_paths"].values() if abs(now - t) <= WINDOW]
        attack = len(families) >= FAMILIES and any(f.startswith("attack-") for f in families)
        return len(paths) > 1 and (attack or SEARCHING <= families)

    @staticmethod
    def _reasons(values):
        return [{"rule": v[2].id, "title": v[2].title, "evidence": v[3]} for v in values]

    def retry_soon(self, source, seconds=60):
        """The block was not applied: decide again in a minute instead of forgetting the source."""
        if source in self.state:
            s = self.state[source]
            s.blocked_at = s.last - WINDOW + seconds

    def _cleanup(self, now):
        if abs(now - self._next_cleanup) < 60:
            return
        self._next_cleanup = now
        for k in [k for k, s in self.state.items() if abs(now - s.last) > WINDOW]:
            del self.state[k]
