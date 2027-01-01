"""Which published flaw a request tries. The table is made by tools/flaws.py from the official description of each CVE.

Each line: page, "?" if asking for it is enough when the site does not have it, its parameters, who makes it, and the flaws.
A flaw with "!" is in the CISA list of the ones that attackers are using.
"""
import posixpath
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

FILE = Path(__file__).parent / "flaws.tsv"
PLUGINS = "/wp-content/plugins/"
SETTINGS = re.compile(r";[^/]*")
MISSING = (404, 410)
MAX_DEPTH = 12


@dataclass(frozen=True)
class Flaw:
    codes: str
    maker: str
    exploited: bool


@lru_cache(1)
def table():
    with FILE.open(encoding="utf-8") as f:
        return {page: rest for page, _, rest in (line.rstrip("\n").partition("\t") for line in f)}


def find(path, status, attack):
    """attack: another rule already saw an attack in this request, so the page and the parameter only say which one."""
    page, _, query = path.partition("?")
    # As the web server does: "//a/./b;x=1/../c" is "/a/c".
    page = "/" + posixpath.normpath(SETTINGS.sub("", page.lower())).strip("/")
    plugin = page.find(PLUGINS)
    if plugin >= 0:
        slug = page[plugin + len(PLUGINS):].partition("/")[0]
        places = [f"{PLUGINS}{slug}/"]
    else:                              # the program may be in any folder of the site
        parts = page.split("/")
        places = ["/" + "/".join(parts[i:]) for i in range(max(1, len(parts) - MAX_DEPTH), len(parts))]
    for place in places:
        rest = table().get(place)
        if rest:
            alone, names, maker, codes = rest.split("\t")
            if alone and status in MISSING or attack and (_names(query) & set(names.split(",")) if names else alone):
                return Flaw(codes.replace("!", ""), maker, "!" in codes)
    return None


def _names(query):
    return {part.partition("=")[0].lower() for part in query.split("&", 300)[:300]}
