"""Read the logs of web servers, proxies, balancers and clouds, and the log of the system."""
import ipaddress
import json
import re
import tomllib
from datetime import datetime
from functools import lru_cache
from importlib import resources
from itertools import islice
from typing import NamedTuple
from urllib.parse import unquote_plus

from . import network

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


NOTHING = Event("", 0.0, "", "", 0, "")      # it was read, and it says nothing for Atalaya
KINDS = frozenset(("LOGIN", "SYSTEM", "FILE", "PROGRAM", "SCAN", "NETWORK", "UNCONFIRMED"))    # what is not a web request


def _verb(method):
    """The client writes the method: it must not pass for one of our own kinds of event, which other rules look at."""
    return "HTTP " + method if method in KINDS else method


# A line of the system log: when, server, program and text.
SYSTEM = re.compile(r"(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) ([\w.:@%-]+) ([^\s\[:{]+)(?:\[\d+\])?: (.*)")
SYSTEM_START = re.compile(r"\d{4}-\d\d-\d\dT|[A-Z][a-z]{2} [ \d]\d \d\d:")
SSH = ("sshd", "sshd-session")
SUDO = ("/usr/bin/sudo", "/usr/lib/cargo/bin/sudo")          # it runs as the person who calls it; any other "sudo" is a copy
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


def _first(data, names):
    for name in names:
        value = data
        for part in name.split("/"):
            if part[0] == "[" and isinstance(value, list):       # [{"name": "User-Agent", "value": "..."}]
                value = next((h.get("value") for h in value if isinstance(h, dict)
                              and str(h.get("name")).lower() == part[1:-1].lower()), None)
            else:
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


with (resources.files(__package__) / "formats.toml").open("rb") as _f:
    FORMATS = list(tomllib.load(_f).values())
WHOLE = re.compile(r"\A[A-Za-z][\w+.-]*://[^/?#]*")


def _moment(when):
    """A date, or a number of seconds, milliseconds, microseconds or nanoseconds."""
    try:
        time = float(when)
    except ValueError:
        return (datetime.fromisoformat(when) if when[:4].isdigit() else datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z")).timestamp()
    if not 0 <= time < 1e20:                 # also "inf" and "nan"
        raise ValueError(when)
    while time > 1e11:
        time /= 1000
    return time


def _without_port(address):
    """"203.0.113.9:443" and "[2001:db8::1]:443", but not "2001:db8::1"."""
    if address.startswith("["):
        return address[1:].partition("]")[0]
    return address.partition(":")[0] if address.count(":") == 1 else address


def _parse_json(line, inside=False):
    try:
        d = _load(line)
        if "__REALTIME_TIMESTAMP" in d:
            return _parse_journal(d)
        if isinstance(d.get("log"), str) and "stream" in d:      # Docker keeps each line of a container inside another one
            return None if inside else parse(d["log"], inside=True)
        if "event_type" in d and ("src_ip" in d or "stats" in d):
            seen = network.read(d)
            if seen != "web":
                if not seen:
                    return NOTHING
                who, method, text, agent, request = seen
                when = _moment(d["timestamp"])
                return Event(who if who[0] == "@" else source_of(who), when, method, text, 0, _ends(agent), request, who if ":" in who and who[0] != "@" else "")
        for f in FORMATS:
            if address := str(_first(d, f["address"])):
                break
        else:
            return None
        address = _without_port(address)
        source, time = source_of(address), _moment(_first(d, f["time"]))
        method, _, rest = str(_first(d, f.get("line", ()))).partition(" ")
        method = str(_first(d, f["method"])) or method
        path = WHOLE.sub("", str(_first(d, f["url"]) or rest.rsplit(" HTTP/", 1)[0]), count=1)
        if path and (query := str(_first(d, f.get("query", ())))) and query != "-":
            path += "?" + query.removeprefix("?")
        status = int(_first(d, f["status"]) or 0)
        agent, referer = (str(_first(d, f.get(x, ()))) for x in ("agent", "referer"))
    except (LookupError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return None
    if not path:
        return None
    path, agent, referer = (_ends(x) for x in (path, agent, referer))
    return Event(source, time, _verb(method), clean_path(path), status, agent, clean_path(referer),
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
    # "sudo" may also carry what a person wrote, under the name of another program.
    sudo = program == "sudo" and d.get("_EXE") in SUDO and d.get("_TRANSPORT") == "syslog"
    if d.get("_UID") != "0" and not sudo:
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


# The log of IIS, and of CloudFront, says the order of its columns in a line that begins with "#Fields:".
W3C = re.compile(r"\d{4}-\d\d-\d\d[ \t]\d\d:\d\d:\d\d[ \t]")
IIS = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status "
       "sc-substatus sc-win32-status time-taken").split()
QUOTED = r'"((?:[^"\\]|\\.)*)"'
BALANCER = re.compile(r"(?:https?|h2|grpcs|wss?) (\S+Z) \S+ (\S+) \S+ \S+ \S+ \S+ (\d{3}|-) \S+ \S+ \S+ " + QUOTED + " " + QUOTED)
PROXY_MANAGER = re.compile(r"\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] (?:\S+ \S+ )?(\d{3}) - (\S+) \S+ \S+ " + QUOTED
                           + r" \[Client (\S+)\] [^\"]*" + QUOTED + " " + QUOTED)
HAPROXY = re.compile(r"(\S+):\d+ \[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d)\.\d+\] \S+ \S+ \S+ (\d{3}|-1) [^{\"]*(?:\{([^}]*)\} )?"
                     r"(?:\{[^}]*\} )?\"([^\"]*)\"")
HASH = re.compile("#([0-9A-F]{2})")
CONTAINER = re.compile(r"\d{4}-\d\d-\d\dT\S+ (?:(?:stdout|stderr) [FP] )?(?=\S)")      # the date that Kubernetes and CloudWatch add
WEB = ("nginx", "apache", "apache2", "httpd", "haproxy", "caddy", "traefik")       # they can write to the system log


def _web(address, time, method, url, status, agent, referer):
    try:
        source = source_of(address)
    except ValueError:
        return None
    return Event(source, time, _verb(method), clean_path(_ends(url)), int(status), _ends(agent), clean_path(_ends(referer)),
                 address if "/" in source else "")


def _parse_w3c(line, fields):
    values = line.rstrip("\r\n").split("\t" if "\t" in line else " ")
    d = {k: "" if v == "-" else v for k, v in zip(fields, values)}
    try:
        time = datetime.fromisoformat(f"{d['date']}T{d['time']}+00:00").timestamp()
        path = d["cs-uri-stem"] + ("?" + d["cs-uri-query"] if d.get("cs-uri-query") else "")
        return _web(d["c-ip"], time, d["cs-method"], path, d["sc-status"] or 0, unquote_plus(d.get("cs(User-Agent)", "")),
                    d.get("cs(Referer)", ""))
    except (KeyError, ValueError):
        return None


def _parse_other(line):
    """The formats of a balancer of AWS, Nginx Proxy Manager and HAProxy."""
    try:
        if m := BALANCER.match(line):
            when, client, status, request, agent = m.groups()
            method, _, rest = unescape(request).partition(" ")
            return _web(_without_port(client), datetime.fromisoformat(when).timestamp(), method,
                        WHOLE.sub("", rest.rsplit(" ", 1)[0], count=1), 0 if status == "-" else status, unescape(agent), "")
        if m := PROXY_MANAGER.match(line):
            when, status, method, path, address, agent, referer = m.groups()
            return _web(address, _stamp(when), method, unescape(path), status, unescape(agent), unescape(referer))
        if m := HAPROXY.match(line):
            address, when, status, headers, request = m.groups()
            plain = lambda x: HASH.sub(lambda h: chr(int(h[1], 16)), x)
            method, _, rest = plain(request).partition(" ")
            agent = plain((headers or "").rpartition("|")[2])       # the last header that it was told to keep
            return _web(address, datetime.strptime(when, "%d/%b/%Y:%H:%M:%S").timestamp(), method, rest.rsplit(" HTTP/", 1)[0],
                        max(0, int(status)), agent if "/" in agent else "", "")
    except ValueError:
        pass
    return None


class Reader:
    """Reads the lines of one log. Some logs say at the beginning in which order their columns are."""

    def __init__(self, path=None):
        self.fields = IIS
        if path:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in islice(f, 10):
                    self(line)

    def __call__(self, line):
        if line.startswith("#Fields:"):
            self.fields = line[8:].split()
            return None
        return parse(line, self.fields)


def parse(line, fields=IIS, inside=False):
    if SYSTEM_START.match(line):                  # first: a user name may contain a whole line of a web log
        container = CONTAINER.match(line)
        if container and line[container.end()] == "{":
            return _parse_json(line[container.end():][:MAX_JSON], inside)
        line = line[:MAX_LINE]
        m = SYSTEM.fullmatch(line.rstrip("\n"))
        if m:
            return _access(m[4]) if m[3] in WEB else _parse_system(line)
        return _access(line[container.end():]) if container else None
    if line.startswith("{"):
        return _parse_json(line[:MAX_JSON], inside)
    line = line[:MAX_LINE]
    return _parse_w3c(line, fields) if W3C.match(line) else _access(line)


def _access(line):
    m = LINE.match(line) or LOOSE.match(line)
    if not m:
        return _parse_other(line)
    address, when, request, status, referer, agent = m.groups()
    try:
        source = source_of(address)
        time = _stamp(when)
    except ValueError:
        return None
    request, agent, referer = (_ends(unescape(x or "")) for x in (request, agent, referer))
    method, _, rest = request.partition(" ")
    path = rest.rsplit(" HTTP/", 1)[0] if rest else request
    return Event(source, time, _verb(method), clean_path(path), int(status), agent, clean_path(referer),
                 address if "/" in source else "")
