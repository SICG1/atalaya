"""Read web server access logs in the combined format (nginx and Apache default)."""
import ipaddress
import re
from datetime import datetime
from typing import NamedTuple
from urllib.parse import unquote_plus

LINE = re.compile(
    r'^(\S+) \S+ .*?\[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?'
)

# A request with unescaped quotes must not become invisible: read it anyway, as widely as possible.
LOOSE = re.compile(r'^(\S+) \S+ .*?\[([^\]]+)\] "(.*)" (\d{3}) \S+(?: ".*?" "(.*)")?\s*$')


class Event(NamedTuple):
    source: str
    time: float
    method: str
    path: str
    status: int
    agent: str


def source_of(address):
    """An IPv6 client controls a whole /64, so count and block the network, not the address."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def clean_path(path):
    """Undo up to two layers of URL encoding: attackers use them to hide a payload."""
    for _ in range(2):
        decoded = unquote_plus(path)
        if decoded == path:
            break
        path = decoded
    return path


def parse(line):
    m = LINE.match(line) or LOOSE.match(line)
    if not m:
        return None
    address, when, request, status, agent = m.groups()
    try:
        source = source_of(address)
        time = datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None
    method, _, rest = request.partition(" ")
    path = rest.rsplit(" HTTP/", 1)[0] if rest else request
    return Event(source, time, method, clean_path(path), int(status), agent or "")
