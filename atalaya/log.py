"""Read web server access logs: the combined format (nginx and Apache default) and JSON (Caddy, Traefik, nginx)."""
import ipaddress
import json
import re
from datetime import datetime
from functools import lru_cache
from typing import NamedTuple
from urllib.parse import unquote_plus

# The date is matched strictly: the user name comes before it, is chosen by the client, and may contain brackets.
_START = r'^(\S+) \S+ .*?\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] '
LINE = re.compile(_START + r'"((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')

# A request with unescaped quotes must not become invisible: read it anyway, as widely as possible.
LOOSE = re.compile(_START + r'"(.*)" (\d{3}) \S+(?: "(.*?)" "(.*)")?\s*$')
ESCAPE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\]))')
MAX_JSON = 8388608  # Caddy and Traefik accept a megabyte of headers, and JSON cut in half cannot be read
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
    address: str = ""              # the full one, when the source is an IPv6 network
    host: str = ""                 # the server where it happened, when it is another one


# A line of the system log: when, server, program and text.
SYSTEM = re.compile(r"(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^\s\[:]+)(?:\[\d+\])?: (.*)")
SYSTEM_START = re.compile(r"\d{4}-\d\d-\d\dT|[A-Z][a-z]{2} [ \d]\d \d\d:")
SSH = ("sshd", "sshd-session")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
# The user name is chosen by the attacker and may contain " from 192.0.2.1 port 22": the true address is the last one.
FAILED = re.compile(r"(?:message repeated \d+ times: \[ )?Failed (?!publickey|none)\S+ for (?:invalid user )?(?P<user>.*)"
                    r" from (?P<ip>\S+) port (?P<port>\d+) ssh2\]?"
                    r"|Invalid user (?P<user2>.*) from (?P<ip2>\S+) port (?P<port2>\d+)"
                    r"|(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (?P<user3>.*)"
                    r" (?P<ip3>\S+) port (?P<port3>\d+) \[preauth\]")
ENTERED = re.compile(r"Accepted (\S+) for (.*) from (\S+) port (\d+) ssh2(?:: .*)?")


@lru_cache(8192)
def source_of(address):
    """An IPv6 client controls a whole /64, so count and block the network, not the address."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


@lru_cache(64)               # many requests share the same second
def _stamp(when):
    return datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp()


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


def _first(data, *names):
    for name in names:
        value = data
        for part in name.split("/"):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, list):
            value = value[0] if value else None
        if value not in (None, ""):
            return value
    return ""


# nginx without escape=json writes \x22 for a quote, which is not JSON: one quote in its name would hide an attacker.
HEX = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|.)")


def _load(line):
    try:
        return json.loads(line)
    except ValueError:
        return json.loads(HEX.sub(lambda m: "\\u00" + m[1] if m[1] else m[0], line))


def _parse_json(line):
    """The first name of each line is Caddy's, then Traefik's, then the usual ones in nginx."""
    try:
        d = _load(line)
        if "__REALTIME_TIMESTAMP" in d:
            return _parse_journal(d)
        address = str(_first(d, "request/client_ip", "request/remote_ip", "ClientHost", "remote_addr"))
        source = source_of(address)
        when = _first(d, "ts", "StartUTC", "time_iso8601", "time_local", "msec", "time")
        try:
            time = float(when)
        except ValueError:
            time = (datetime.fromisoformat(when) if when[:4].isdigit()
                    else datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z")).timestamp()
        method, _, rest = str(_first(d, "request_line", "request")).partition(" ") if "remote_addr" in d else ("", "", "")
        method = str(_first(d, "request/method", "RequestMethod", "request_method")) or method
        path = str(_first(d, "request/uri", "RequestPath", "request_uri")) or rest.rsplit(" HTTP/", 1)[0]
        status = int(_first(d, "status", "DownstreamStatus", "OriginStatus"))
        agent = _first(d, "request/headers/User-Agent", "request_User-Agent", "http_user_agent")
        referer = _first(d, "request/headers/Referer", "request_Referer", "http_referer")
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return None
    if not path:
        return None
    path, agent, referer = (_ends(str(x)) for x in (path, agent, referer))
    return Event(source, time, method, clean_path(path), status, agent, clean_path(referer),
                 address if "/" in source else "")


@lru_cache(64)
def _system_stamp(when):
    if when[0].isdigit():
        return datetime.fromisoformat(when).timestamp()
    # The old format has no year and uses the clock of the server.
    month, day, clock = when[:3], int(when[4:6]), [int(x) for x in when[7:].split(":")]
    now = datetime.now()
    then = datetime(now.year, MONTHS.index(month) + 1, day, *clock)
    return (then if then.timestamp() < now.timestamp() + 86400 else then.replace(year=now.year - 1)).timestamp()


def _parse_system(line):
    m = SYSTEM.fullmatch(line.rstrip("\n"))
    if not m:
        return None
    when, host, program, text = m.groups()
    try:
        return _happened(_system_stamp(when), host, program, text)
    except ValueError:
        return None


def _parse_journal(d):
    """The journal says who wrote each line. In a text file any user of the server can pretend to be sshd."""
    program, text = str(d.get("SYSLOG_IDENTIFIER") or d.get("_COMM") or ""), d.get("MESSAGE")
    if not isinstance(text, str):                 # the journal gives a list of numbers when it is not text
        text = bytes(text or ()).decode(errors="replace")
    if d.get("_UID") != "0" and program != "sudo":
        program = f"user {d.get('_UID')} as {program}"
    return _happened(int(d["__REALTIME_TIMESTAMP"]) / 1e6, str(d.get("_HOSTNAME") or "?"), program, text)


def _happened(time, host, program, text):
    """Logins become requests of an address; the rest is something that happened in a server."""
    try:
        if program in SSH:
            if f := FAILED.fullmatch(text):
                user, address, port = (f["user"] or f["user2"] or f["user3"] or "", f["ip"] or f["ip2"] or f["ip3"],
                                       f["port"] or f["port2"] or f["port3"])
                source = source_of(address)
                if f["port"]:              # a password. The other lines only say that the connection failed
                    port += f"/{time}"
                return Event(source, time, "LOGIN", user[:100], 401, "ssh", port, address if "/" in source else "")
            if e := ENTERED.fullmatch(text):
                source = source_of(e[3])
                return Event(source, time, "LOGIN", e[2][:100], 200, "ssh, " + e[1], e[4], e[3] if "/" in source else "")
    except ValueError:
        return None
    return Event("@" + host[:100], time, "SYSTEM", f"{program}: {text}"[:2000], 0, "")


def parse(line):
    if SYSTEM_START.match(line):                  # first: a user name may contain a whole line of a web log
        return _parse_system(line[:MAX_LINE])
    if line.startswith("{"):
        return _parse_json(line[:MAX_JSON])
    line = line[:MAX_LINE]
    m = LINE.match(line) or LOOSE.match(line)
    if not m:
        return None
    address, when, request, status, referer, agent = m.groups()
    try:
        source = source_of(address)
        time = _stamp(when)
    except ValueError:
        return None
    request, agent, referer = (_ends(unescape(x or "")) for x in (request, agent, referer))
    method, _, rest = request.partition(" ")
    path = rest.rsplit(" HTTP/", 1)[0] if rest else request
    return Event(source, time, method, clean_path(path), int(status), agent, clean_path(referer),
                 address if "/" in source else "")
