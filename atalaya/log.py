"""Read web server access logs in the combined format (nginx and Apache default)."""
import ipaddress
import re
from datetime import datetime
from typing import NamedTuple
from urllib.parse import unquote_plus

# The date is matched strictly: the user name comes before it, is chosen by the client, and may contain brackets.
_START = r'^(\S+) \S+ .*?\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] '
LINE = re.compile(_START + r'"((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')

# A request with unescaped quotes must not become invisible: read it anyway, as widely as possible.
LOOSE = re.compile(_START + r'"(.*)" (\d{3}) \S+(?: "(.*?)" "(.*)")?\s*$')
ESCAPE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\]))')
MAX_LINE = 262144   # escaping multiplies by four what nginx and Apache accept
MAX_FIELD = 8192    # what they accept by default for one line of the request


class Event(NamedTuple):
    source: str
    time: float
    method: str
    path: str
    status: int
    agent: str
    referer: str = ""


def source_of(address):
    """An IPv6 client controls a whole /64, so count and block the network, not the address."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def unescape(text):
    """Undo what nginx (\\x22) and Apache (\\") do to quotes and backslashes when they write the log."""
    return ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], text)


def _ends(text):
    """Of a field longer than the default limit, keep both ends: padding must not push an attack out of sight."""
    return text if len(text) <= MAX_FIELD else text[: MAX_FIELD // 2] + " " + text[-MAX_FIELD // 2 :]


def clean_path(path):
    """Undo up to two layers of URL encoding: attackers use them to hide a payload."""
    for _ in range(2):
        decoded = unquote_plus(path)
        if decoded == path:
            break
        path = decoded
    return path


def parse(line):
    line = line[:MAX_LINE]
    m = LINE.match(line) or LOOSE.match(line)
    if not m:
        return None
    address, when, request, status, referer, agent = m.groups()
    try:
        source = source_of(address)
        time = datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None
    request, agent, referer = (_ends(unescape(x or "")) for x in (request, agent, referer))
    method, _, rest = request.partition(" ")
    path = rest.rsplit(" HTTP/", 1)[0] if rest else request
    return Event(source, time, method, clean_path(path), int(status), agent, clean_path(referer))
