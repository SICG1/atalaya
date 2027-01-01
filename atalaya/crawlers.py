"""Is it really the search engine it says it is? The owners publish how to check: ask the DNS in both directions."""
import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor

OWNERS = [(re.compile(name, re.IGNORECASE), domains) for name, domains in (
    (r"googlebot|google-inspectiontool|googleother", (".googlebot.com", ".google.com")),
    (r"bingbot|adidxbot|msnbot", (".search.msn.com",)),
    (r"applebot", (".applebot.apple.com",)),
    (r"\byandex(?:(?:\w*bot)|images|video|media|blogs|favicons|webmaster|metrika|direct)\b", (".yandex.com", ".yandex.net", ".yandex.ru")),
    (r"baiduspider", (".crawl.baidu.com", ".crawl.baidu.jp")),
)]


NOT_FOUND = (1, 4, -2, -5, 11001, 11004)     # the DNS did answer: no such name or address, in Linux and in Windows
FRESH, RETRY, MAX, WAITING = 86400, 60, 5000, 100


def _owner(agent):
    return next((domains for pattern, domains in OWNERS if pattern.search(agent)), None)


def verifiable(agent):
    return _owner(agent) is not None


def genuine(address, agent, name_of=socket.gethostbyaddr, addresses_of=socket.getaddrinfo):
    """True or False, or None when the owner is unknown or the DNS does not answer."""
    domains = _owner(agent)
    if domains is None:
        return None
    try:
        name = name_of(address)[0].rstrip(".").lower()
        if not name.endswith(domains):
            return False
        found = {ipaddress.ip_address(a[4][0]) for a in addresses_of(name, None)}
        return ipaddress.ip_address(address) in found
    except (socket.herror, socket.gaierror) as err:
        return False if err.errno in NOT_FOUND else None
    except (OSError, ValueError):
        return None


class Impostors:
    """Checks in the background: the attacker owns the DNS of its address and could answer slowly on purpose.

    While the DNS does not answer, the name is believed. Otherwise a failure of your DNS would block Google, and the
    attacker wins nothing new: with the name of a browser it is not blocked by these counters either.
    """

    def __init__(self, check=genuine, clock=time.time):
        self.check, self.clock, self.pool = check, clock, ThreadPoolExecutor(2, thread_name_prefix="dns")
        self.known, self.waiting = {}, set()

    def __call__(self, address, agent):
        owner = _owner(agent)
        if owner is None:
            return False
        key = (address, owner)
        verdict, since = self.known.get(key, (None, float("-inf")))
        if key not in self.waiting and len(self.waiting) < WAITING \
                and self.clock() - since > (RETRY if verdict is None else FRESH):
            self.waiting.add(key)
            self.pool.submit(self._ask, key, agent)
        return verdict is False

    def verified(self, address, agent):
        """The DNS already said that it is the real one."""
        return self.known.get((address, _owner(agent)), (None, 0))[0] is True

    def _ask(self, key, agent):
        try:
            verdict = self.check(key[0], agent)
            while len(self.known) >= MAX:
                self.known.pop(next(iter(self.known)), None)
            self.known[key] = (verdict, self.clock())
        finally:
            self.waiting.discard(key)
