"""Is it really the search engine it says it is? The owners publish how to check: ask the DNS in both directions."""
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor

OWNERS = [(re.compile(name, re.IGNORECASE), domains) for name, domains in (
    (r"googlebot|google-inspectiontool|googleother", (".googlebot.com", ".google.com")),
    (r"bingbot|adidxbot|msnbot", (".search.msn.com",)),
    (r"applebot", (".applebot.apple.com",)),
    (r"yandex", (".yandex.com", ".yandex.net", ".yandex.ru")),
    (r"baiduspider", (".crawl.baidu.com", ".crawl.baidu.jp")),
)]


def verifiable(agent):
    return any(pattern.search(agent) for pattern, _ in OWNERS)


def genuine(address, agent, name_of=socket.gethostbyaddr, addresses_of=socket.getaddrinfo):
    """True or False, or None when the owner is unknown or the DNS does not answer."""
    domains = next((d for pattern, d in OWNERS if pattern.search(agent)), None)
    if domains is None:
        return None
    try:
        name = name_of(address)[0].rstrip(".").lower()
        if not name.endswith(domains):
            return False
        found = {ipaddress.ip_address(a[4][0]) for a in addresses_of(name, None)}
        return ipaddress.ip_address(address) in found
    except socket.herror:
        return False                   # the address has no name, and theirs always have one
    except (OSError, ValueError):
        return None


class Impostors:
    """Checks in the background: the attacker owns the DNS of its address and could answer slowly on purpose."""

    def __init__(self, check=genuine):
        self.check, self.known, self.pool = check, {}, ThreadPoolExecutor(2, thread_name_prefix="dns")

    def __call__(self, source, agent):
        if source not in self.known:
            if len(self.known) >= 5000:
                self.known.pop(next(iter(self.known)))
            self.known[source] = None
            self.pool.submit(self._ask, source, agent)
        return self.known[source] is False

    def _ask(self, source, agent):
        self.known[source] = self.check(source, agent)
