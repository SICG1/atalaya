"""Turn requests into decisions. A decision always says why."""
import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache

from . import crawlers, flaws, i18n
from .addresses import Lookup
from .rules import HOST_FIELDS, LOGIN_COUNTERS

WINDOW = 600        # seconds that a signal is remembered
FAMILIES = 2        # signals of this many different families, together, mean an attack
SEARCHING = {"secrets", "admin-surfaces", "automation"}  # all three: a dictionary of hidden pages is being tried
FAILED = (400, 401, 403, 404, 405)
# One site runs one of these, so asking for several that are missing is guessing.
TECHNOLOGY = re.compile(r"\.(?:(php\d?|phtml)|(aspx?|ashx|asmx)|(jspx?|do|action)|(cgi|pl)|(cfm))(?:[/;]|$)", re.IGNORECASE)
# A page with broken images, or a list of old files by date, is not somebody guessing.
STATIC = re.compile(r"\.(?:css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|ogg|pdf|txt|xml)$",
                    re.IGNORECASE)
DIGITS = re.compile(r"\d+")
LOGIN = re.compile(r"/(?:[\w-]*(?:log-?[io]n|sign-?in)[\w.-]*|xmlrpc\.php)/?$", re.IGNORECASE)
# After a site moves, search engines ask for hundreds of old pages. The DNS says who is really one: see crawlers.py.
# shortcut: a small crawler without a published way to check it is believed.
CRAWLER = re.compile(r"bot\b|crawl|spider|slurp", re.IGNORECASE)
# A page on another site can make a visitor's browser ask for anything, but it cannot change the name of the browser.
BROWSER = re.compile(r"^Mozilla/5\.0 \([^)]*\).*(?:AppleWebKit/|Gecko/)")
MAX_ITEMS = 500     # per source, so one client cannot fill the memory
MAX_SOURCES = 50000 # and neither can many


@dataclass
class Decision:
    source: str
    time: float
    action: str
    reasons: list
    login: str = ""          # "failed" or "entered": it came through the door of the administrator, not of the website


@dataclass
class _State:
    last: float = 0.0
    signals: dict = field(default_factory=dict)   # rule id -> (time, family, evidence)
    counters: dict = field(default_factory=dict)  # counter -> {value: time}
    blocked_at: float = float("-inf")
    told: dict = field(default_factory=dict)      # rule id -> time of the last notice
    flaws: dict = field(default_factory=dict)     # the last published flaws that it tried
    alerts: dict = field(default_factory=dict)    # the last ones of the network sensor


class Detector:
    def __init__(self, rules, allow=(), known=(), impostor=lambda source, agent: False):
        self.patterns = [r for r in rules if not r.counter and r.field != "agent" and r.field not in HOST_FIELDS]
        self.host_patterns = [r for r in rules if r.field in HOST_FIELDS]
        self.agent_patterns = [r for r in rules if r.field == "agent"]
        self.counting = [r for r in rules if r.counter and r.counter not in LOGIN_COUNTERS]
        self.login_rules = [r for r in rules if r.counter in LOGIN_COUNTERS]
        self.logins = {}               # address -> its failed connections; kept a day, because some try slowly
        self.allow = [ipaddress.ip_network(n, strict=False) for n in allow]
        self.rules, self.known_list = rules, known
        self.known = Lookup(known)
        self._attempts = 0
        self.impostor, self.verified = impostor, getattr(impostor, "verified", lambda *who: False)
        self._allowed = lru_cache(8192)(self.allowed)
        self._by_agent = lru_cache(1024)(self._agent_matches)   # a few programs make most of the requests
        self.state = {}
        self.told_inside = {}          # an infected computer calls home every minute: it is told once in a while
        self._next_cleanup = 0.0

    def another(self):
        """The same rules with an empty memory. What one server says must not decide about another."""
        return Detector(self.rules, [str(n) for n in self.allow], self.known_list, self.impostor)

    def _agent_matches(self, agent):
        found = ((r, r.pattern.search(agent)) for r in self.agent_patterns)
        return [(r, m.group(0)[:80]) for r, m in found if m]

    def allowed(self, source):
        net = ipaddress.ip_network(source)
        if net.is_loopback or net.is_link_local:
            return True
        return any(net.version == a.version and net.overlaps(a) for a in self.allow)

    def feed(self, e):
        if not e.source:
            return None
        if e.source.startswith("@"):
            return self._inside(e)
        if self._allowed(e.source):
            return None
        self._cleanup(e.time)
        # The website and the door of the server are apart: a block of one must not silence the other.
        key = ("login", e.source) if e.method == "LOGIN" else e.source
        if key not in self.state and len(self.state) >= MAX_SOURCES:
            del self.state[next(iter(self.state))]
        s = self.state.pop(key, None) or _State()
        self.state[key] = s            # keep the dictionary ordered by last use
        s.last = e.time
        if self.known.sizes and e.source in self.known:
            self._count(s, "known_address", e.source, e.time)
        if e.method == "LOGIN":
            return self._login(e, s)
        if e.method in ("NETWORK", "UNCONFIRMED", "SCAN"):
            return self._network(e, s)

        agent = self._by_agent(e.agent) if len(e.agent) < 600 else self._agent_matches(e.agent)
        for r, evidence in agent:
            s.signals[r.id] = (e.time, r.family, r, evidence)
        if agent:
            self._count(s, "suspicious_paths", e.path, e.time)
        attack = False
        for r in self.patterns:
            m = r.pattern.search(getattr(e, r.field))
            if m:
                s.signals[r.id] = (e.time, r.family, r, m.group(0)[:80])
                self._count(s, "suspicious_paths", e.path, e.time)
                attack = attack or r.field == "path" and r.family.startswith("attack-")
                if r.field == "path" and r.family.startswith("attack-") and not BROWSER.search(e.agent):
                    # A search engine follows any link, but only the ones that can be checked are believed here.
                    self._suspect(s, "attack_paths", e.path, e, crawlers.verifiable(e.agent))
        self._flaw(e, s, attack)
        if "?" in e.path:
            for name in e.path.partition("?")[2].split("&", 300)[:300]:
                self._count(s, "parameters", DIGITS.sub("0", name.partition("=")[0]), e.time)
        if e.status in FAILED:
            page = e.path.partition("?")[0]
            self._count(s, "failed_paths", page, e.time)
            technology = TECHNOLOGY.search(page)
            if technology:
                self._count(s, "technologies", technology.lastindex, e.time)
            browser = BROWSER.search(e.agent)
            # Not 401: an application whose session has expired repeats it, and nobody is attacking.
            if e.status != 401 and e.referer in ("", "-") and not STATIC.search(page):
                self._suspect(s, "browser_guesses" if browser else "guessed_pages", DIGITS.sub("0", page).lower(), e,
                              CRAWLER.search(e.agent))
            if e.method == "POST" and e.status in (401, 403) and LOGIN.search(page):
                self._attempts += 1
                self._count(s, "browser_logins" if browser else "failed_logins", self._attempts, e.time)
        self._count(s, "agents", e.agent, e.time)
        self._counters(e, s)
        return self._decide(e, s)

    def _counters(self, e, s):
        for r in self.counting:
            seen = s.counters.get(r.counter, {})
            if len(seen) >= r.threshold:
                n = sum(abs(e.time - t) <= r.window for t in seen.values())
                if n >= r.threshold:
                    s.signals[r.id] = (e.time, r.family, r, " ".join(s.flaws) if "flaw" in r.counter
                                       else "; ".join(s.alerts) if r.counter.startswith("network_") else f"{n} / {r.window} s")

    def _network(self, e, s):
        """What Suricata saw. The same request may be in the log of the website, so it is not one more suspicious page."""
        if e.method == "SCAN":
            self._count(s, "doors", e.path, e.time)
        else:
            name = e.path.rpartition(" (")[0]
            s.alerts.pop(name, None)
            s.alerts[name] = None
            if len(s.alerts) > 4:
                del s.alerts[next(iter(s.alerts))]
            self._count(s, "network_alerts", name, e.time)
            # A page of another site can make a browser send attacks, and the sender of a lonely packet may be false.
            if e.method == "NETWORK" and not BROWSER.search(e.agent):
                # One request can raise many alerts. A search engine follows the links with attacks that others leave for it.
                self._suspect(s, "network_attacks", e.referer, e, crawlers.verifiable(e.agent))
        self._counters(e, s)
        return self._decide(e, s)

    def _flaw(self, e, s, attack):
        flaw = flaws.find(e.path, e.status, attack)
        if not flaw:
            return
        browser, crawler = BROWSER.search(e.agent), crawlers.verifiable(e.agent)
        self._suspect(s, "browser_flaws" if browser and not crawler else "flaw_makers", flaw.maker, e, crawler)
        # A search engine still asks for the pages of a program that the site had.
        who = e.address or e.source, e.agent
        if crawler and not self.impostor(*who) and (not attack or self.verified(*who)):
            return
        code = flaw.codes.split()[0]
        s.flaws.pop(code, None)
        s.flaws[code] = None
        if len(s.flaws) > 5:
            del s.flaws[next(iter(s.flaws))]
        self._count(s, "flaws", flaw.codes, e.time)
        if flaw.exploited:
            self._count(s, "exploited_flaws", flaw.codes, e.time)
        if not browser or crawler:
            self._count(s, "program_flaws", flaw.codes, e.time)
            self._count(s, "suspicious_paths", e.path, e.time)

    def _inside(self, e):
        """Something that happened in a server. Nobody to block, so each match is told."""
        found = [(r, m) for r in self.host_patterns if r.field == e.method.lower() and (m := r.pattern.search(e.path))]
        if not found:
            return None
        if e.method == "NETWORK":
            key = e.source, e.path.rpartition(" (")[0]
            last = self.told_inside.pop(key, float("-inf"))
            repeated = abs(e.time - last) <= WINDOW
            self.told_inside[key] = last if repeated else e.time
            if len(self.told_inside) > MAX_ITEMS:
                del self.told_inside[next(iter(self.told_inside))]
            if repeated:
                return None
        return Decision(e.source, e.time, "alarm" if any(r.action == "alarm" for r, _ in found) else "observe",
                        self._reasons((e.time, r.family, r, m.group(0)[:200]) for r, m in found))

    def _login(self, e, s):
        """Each password counts, and a connection without passwords counts once, however many lines it writes."""
        entered = e.status == 200
        seen = self.logins.pop(e.source, {})
        port, password, _ = e.referer.partition("/")
        if not entered and (password or not any(k.startswith(port + "/") for k in seen)):
            seen.pop(port, None)
            seen[e.referer] = e.time
            if len(seen) > MAX_ITEMS:
                del seen[next(iter(seen))]
        if seen:
            self.logins[e.source] = seen
            if len(self.logins) > MAX_SOURCES:
                del self.logins[next(iter(self.logins))]
        login = "failed"
        for r in self.login_rules:
            n = sum(abs(e.time - t) <= r.window for t in seen.values())
            if n >= r.threshold and entered == (r.counter == "login_after_failures"):
                s.signals[r.id] = (e.time, r.family, r, f"{e.path!a}, {n} / {r.window} s")
                login = "entered" if entered else "failed"
                break                  # the first one says it; the slow rule is for those who wait
        if login == "entered":
            s.blocked_at = float("-inf")     # even if it was blocked: somebody is inside
            del self.logins[e.source]
        decision = self._decide(e, s)
        if decision:
            decision.login = login
        return decision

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
        if not any(abs(now - t) <= WINDOW for t in s.counters.get("program_flaws", {}).values()):
            families.discard("published-flaw")     # only from a browser: any page can make it ask for that
        if not any(abs(now - t) <= WINDOW for t in s.counters.get("network_attacks", {}).values()):
            families.discard("attack-network")     # the address may be false, or it is a browser
        paths = [t for t in s.counters.get("suspicious_paths", {}).values() if abs(now - t) <= WINDOW]
        attack = len(families) >= FAMILIES and any(f.startswith("attack-") for f in families)
        if attack and "known" in families:
            return True
        return len(paths) > 1 and (attack or SEARCHING <= families)

    @staticmethod
    def _reasons(values):
        return [{"rule": v[2].id, "title": i18n.title(v[2]), "evidence": v[3]}
                | ({"technique": v[2].technique} if v[2].technique else {}) for v in values]

    def retry_soon(self, source, login=False, seconds=60):
        """The block was not applied: decide again in a minute instead of forgetting the source."""
        if s := self.state.get(("login", source) if login else source):
            s.blocked_at = s.last - WINDOW + seconds

    def _suspect(self, s, name, value, e, crawler):
        """Keep apart what a search engine asks for. If the DNS says that it is not one, all of it counts."""
        apart = "claimed_" + name
        if crawler and not self.impostor(e.address or e.source, e.agent):
            name = apart
        elif crawler and apart in s.counters:
            s.counters.setdefault(name, {}).update(s.counters.pop(apart))
        self._count(s, name, value, e.time)

    def decide_again(self):
        """What was read from the past blocked nobody, so whoever goes on attacking must be decided now."""
        for s in self.state.values():
            s.blocked_at = float("-inf")

    def _cleanup(self, now):
        if abs(now - self._next_cleanup) < 60:
            return
        self._next_cleanup = now
        for k in [k for k, s in self.state.items() if abs(now - s.last) > WINDOW]:
            del self.state[k]
        for k in [k for k, seen in self.logins.items() if abs(now - next(reversed(seen.values()))) > 86400]:
            del self.logins[k]
