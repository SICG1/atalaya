"""Build atalaya/flaws.tsv: which page and which parameter each published flaw uses.

It reads the official description of every CVE in the National Vulnerability Database. Nobody else's rules are used.

python tools/flaws.py DIRECTORY     DIRECTORY keeps the downloads: about 270 MB
"""
import gzip
import json
import re
import sys
import urllib.request
from collections import defaultdict
from datetime import date
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).parents[1]
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
EXPLOITED = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
PAGE = re.compile(r"(?<![\w.:/\\@<-])(/?(?:[\w.~%+-]+/)*[\w~%+-][\w.~%+-]*\.(?:php\d?|phtml|aspx?|ashx|asmx|jspx?|do|action|cgi|pl|cfm|htm))(?![\w/(-])", re.I)
SERVICE = re.compile(r"(?<![\w.:/\\@<>-])(/(?:[\w.~%+-]+/)+[\w.~%+-]*[\w])(?![\w(])")
PLUGIN = re.compile(r"(?:plugins\.(?:trac|svn)\.wordpress\.org/(?:browser/|changeset/[^ ]*?(?:old|new)_path=(?:%2F|/))?|wordpress\.org/plugins/|/wp-content/plugins/)([a-z0-9][a-z0-9_-]{3,})", re.I)
PARAMETER = (re.compile(r"(?:arguments?|parameters?:?) [\"'`]?([A-Za-z_][\w\[\]-]{0,40})(?:[\"'`]|\b)"),
             re.compile(r"[\"'`]?\b([A-Za-z_][\w\[\]-]{0,40})[\"'`]? (?:GET |POST |HTTP |request |URL |query )?parameters?\b"))
NOT_A_NAME = set("""a an and any are as at by can different following for from get http in is it its multiple of on or other parameter parameters post query
request several some that the this to unspecified unknown url user value various via was when which with input leads results arguments manipulation affected
vulnerable crafted certain these those each all both field file id_ name_ string passed new same single remote username_""".split())
# What a program reads inside the computer, not what a visitor asks for.
INSIDE = re.compile(r"^/(?:etc|usr|var|tmp|proc|home|opt|s?bin|dev|sys|root|lib\d*|mnt|boot|run|media|srv|windows|users|system32|drivers?|kernel|net|fs|mm|arch|src|include|library|applications|private|data/local)(?:/|$)", re.I)
# "a flaw in Example Shop 2.1": only for the flaws that do not have their product in the database.
NAMED = re.compile(r"\b(?:in|of) (?:the )?([A-Z][\w.+-]*(?: [A-Z&][\w.+-]*){0,5})")
# Folders of the source code and of the repository of WordPress, which no site has.
SOURCE = re.compile(r"/src/main/|/resolve/main/|/app/http/|/meta-inf/")
NOT_A_PLUGIN = {"changeset", "browser", "trunk", "tags", "plugins", "developers", "support"}
MAX_PRODUCTS = 3        # a page that many products have says nothing
MAX_FLAWS = 3           # the newest ones of each page are enough to know what is being tried


def download(directory):
    for name, url in [(f"{y}.gz", NVD.format(y)) for y in range(2002, date.today().year + 1)] + [("kev.json", EXPLOITED)]:
        if not (directory / name).exists():
            print("downloading", name)
            with urllib.request.urlopen(url, timeout=300) as r:
                (directory / name).write_bytes(r.read())


def flaws(file):
    """One at a time: a year does not fit in the memory of a small computer."""
    decoder, skip = json.JSONDecoder(), re.compile(r"[\s,]*")
    with gzip.open(file, "rt", encoding="utf-8") as f:
        text = f.read(1 << 20)
        at = text.index("[", text.index('"vulnerabilities"')) + 1
        while True:
            at = skip.match(text, at).end()
            try:
                item, at = decoder.raw_decode(text, at)
            except ValueError:
                more = f.read(1 << 20)
                if not more:
                    return
                text, at = text[at:] + more, 0
                continue
            yield item["cve"]


def products(cve):
    found = {}
    for c in cve.get("configurations", ()):
        for n in c["nodes"]:
            for m in n["cpeMatch"]:
                if m["vulnerable"]:
                    found[tuple(re.split(r"(?<!\\):", m["criteria"])[3:5])] = None
    if not found and (m := NAMED.search(english(cve))):
        found[("", re.sub(r"[^a-z0-9]+", "_", m[1].lower()).strip("_"))] = None
    return list(found)


def english(cve):
    return next(d["value"] for d in cve["descriptions"] if d["lang"] == "en")


def read(cve):
    """(pages, parameters, plugins) of one flaw."""
    text = english(cve)
    pages = {m[1] for p in (PAGE, SERVICE) for m in p.finditer(text)}
    pages = {"/" + p.lower().strip("/") for p in pages if not INSIDE.match(p) and ".." not in p and "%" not in p and not SOURCE.search(p.lower())}
    names = {m[1] for p in PARAMETER for m in p.finditer(text)}
    names = {n for n in names if n.lower() not in NOT_A_NAME and len(n) > 1}
    plugins = {m[1].lower() for r in cve.get("references", ()) for m in PLUGIN.finditer(r["url"])} | {m[1].lower() for m in PLUGIN.finditer(text)}
    plugins -= NOT_A_PLUGIN
    return pages, names, plugins


def year(file):
    rows = []
    for cve in flaws(file):
        if cve.get("vulnStatus") != "Rejected":
            pages, names, plugins = read(cve)
            if pages or plugins:
                rows.append((cve["id"], pages, names, plugins, products(cve)))
    return rows


def telling(page):
    """Nobody asks for this page by accident on a site that does not have it."""
    parts = page.strip("/").split("/")
    if "." in parts[-1]:
        return len(parts) > 1 and len(page) >= 14 and not parts[-1].startswith(("index.", "login.", "default.", "search.", "admin."))
    return parts[0] == "goform" and len(page) > 11 or len(parts) > 2 and len(page) >= 20


def newest(codes, exploited):
    """The ones being exploited first, and then by date."""
    order = sorted(codes, key=lambda c: (c in exploited, *map(int, c.split("-")[1:])), reverse=True)
    return " ".join(c + "!" * (c in exploited) for c in order[:MAX_FLAWS])


def table(rows, exploited):
    pages, plugins = {}, defaultdict(set)
    for code, found, names, slugs, made in rows:
        for slug in slugs:
            plugins[slug].add(code)
        for page in found:
            codes, parameters, makers = pages.setdefault(page, (set(), set(), set()))
            codes.add(code)
            parameters.update(n.lower() for n in names)
            makers.update(made or [("", "")])
    for page, (codes, names, made) in pages.items():
        makers = {m for m, _ in made}
        if len(made) > MAX_PRODUCTS and len(makers) > 1 or "wp-content/plugins/" in page:
            continue
        alone = telling(page) and len(makers) == 1
        if not alone and not names:
            continue
        maker, product = min(made)
        yield page, "?" if alone else "", ",".join(sorted(names)[:12]), maker or product, newest(codes, exploited)
    for slug, codes in plugins.items():
        yield f"/wp-content/plugins/{slug}/", "?", "", "wordpress " + slug, newest(codes, exploited)


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    download(directory)
    with Pool(4) as pool:
        rows = [r for part in pool.imap(year, sorted(directory.glob("2*.gz"))) for r in part]
    exploited = {v["cveID"] for v in json.loads((directory / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]}
    found = {r[0]: r for r in table(rows, exploited)}
    for line in (ROOT / "tools" / "pages.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        page, maker, code = line.split("\t")
        found[page] = (page, "?", "", maker, newest({code}, exploited))
    lines = sorted("\t".join(r) for r in found.values())
    (ROOT / "atalaya" / "flaws.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(len(lines), "pages,", len({c.rstrip("!") for l in lines for c in l.split("\t")[4].split()}), "flaws")
