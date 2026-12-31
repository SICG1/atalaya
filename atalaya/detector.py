"""Turn requests into decisions. A decision always says why."""
import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field

WINDOW = 600        # seconds that a signal is remembered
FAMILIES = 2        # signals of this many different families, together, mean an attack
FAILED = (400, 401, 403, 404, 405)
# One site runs one of these, so asking for several that are missing is guessing.
TECHNOLOGY = re.compile(r"\.(?:(php\d?|phtml)|(aspx?|ashx|asmx)|(jspx?|do|action)|(cgi|pl)|(cfm))(?:[/;]|$)", re.IGNORECASE)
MAX_ITEMS = 2000    # per source, so one client cannot fill the memory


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
        self.recent = deque(maxlen=1000)
        self._next_cleanup = 0.0

    def allowed(self, source):
        net = ipaddress.ip_network(source)
        if net.is_loopback or net.is_link_local:
            return True
        return any(net.version == a.version and net.overlaps(a) for a in self.allow)

    def behind_proxy(self):
        """One source sending most of the traffic is usually our own proxy: blocking it blocks everyone."""
        if len(self.recent) < 200:
            return None
        top = max(set(self.recent), key=self.recent.count)
        return top if self.recent.count(top) > len(self.recent) * 0.6 else None

    def feed(self, e):
        self.recent.append(e.source)
        if self.allowed(e.source):
            return None
        self._cleanup(e.time)
        s = self.state.setdefault(e.source, _State())
        s.last = max(s.last, e.time)

        for r in self.patterns:
            text = e.agent if r.field == "agent" else e.path
            m = r.pattern.search(text)
            if m:
                s.signals[r.id] = (e.time, r.family, r, m.group(0)[:80])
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
                n = sum(e.time - t <= r.window for t in seen.values())
                if n >= r.threshold:
                    s.signals[r.id] = (e.time, r.family, r, f"{n} in {r.window} s")
        return self._decide(e, s)

    @staticmethod
    def _count(s, name, value, time):
        seen = s.counters.setdefault(name, {})
        seen.pop(value, None)          # keep the dictionary ordered by last use
        seen[value] = time
        if len(seen) > MAX_ITEMS:
            del seen[next(iter(seen))]

    def _decide(self, e, s):
        live = {k: v for k, v in s.signals.items() if e.time - v[0] <= WINDOW}
        s.signals = live
        if not live:
            return None
        strong = [v for v in live.values() if v[2].action == "block"]
        families = {v[1] for v in live.values()}
        if strong or len(families) >= FAMILIES:
            if e.time - s.blocked_at <= WINDOW:
                return None
            s.blocked_at = e.time
            return Decision(e.source, e.time, "block", self._reasons(strong or live.values()))
        new = [v for k, v in live.items() if e.time - s.told.get(k, float("-inf")) > WINDOW]
        if not new or e.time - s.blocked_at <= WINDOW:
            return None
        s.told.update((v[2].id, e.time) for v in new)
        return Decision(e.source, e.time, "observe", self._reasons(new))

    @staticmethod
    def _reasons(values):
        return [{"rule": v[2].id, "title": v[2].title, "evidence": v[3]} for v in values]

    def _cleanup(self, now):
        if now < self._next_cleanup:
            return
        self._next_cleanup = now + 60
        for k in [k for k, s in self.state.items() if now - s.last > WINDOW]:
            del self.state[k]
