"""Which installed programs have known flaws. It asks two public databases: OSV and the CISA list of exploited flaws."""
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

OSV = "https://api.osv.dev/v1/querybatch"
# The copy that CISA keeps in GitHub: its own site refuses many servers.
EXPLOITED = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CVE = re.compile(r"CVE-\d{4}-\d+")
MAX_PAGES = 40


def _run(*command):
    r = subprocess.run(command, text=True, capture_output=True, env=os.environ | {"LC_ALL": "C"})
    if r.returncode:
        raise RuntimeError(f"{command[0]}: {r.stderr.strip()[-300:]}")
    return r.stdout


def _get(url, body=None):
    request = urllib.request.Request(url, json.dumps(body).encode() if body else None,
                                     {"Content-Type": "application/json", "User-Agent": "atalaya"})
    with urllib.request.urlopen(request, timeout=60) as r:
        return json.load(r)


def system(release=None):
    """The name that OSV gives to this system, or None."""
    if release is None:
        file = Path("/etc/os-release")
        release = file.read_text(encoding="utf-8") if file.exists() else ""
    values = {k: v.strip('"') for k, _, v in (line.partition("=") for line in release.splitlines())}
    name, version = values.get("ID"), values.get("VERSION_ID", "")
    if name == "debian" and version:
        return "Debian:" + version
    if name == "ubuntu" and version:
        year, _, month = version.partition(".")
        return "Ubuntu:" + version + (":LTS" if month == "04" and int(year) % 2 == 0 else "")
    return None


def installed(run=_run):
    """Source packages, because the flaws are listed by source: {(source, version): {binary names}}."""
    found = {}
    for line in run("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${source:Package}\t${source:Version}\t${Package}\n").splitlines():
        status, source, version, name = line.split("\t")
        if status.startswith("ii"):
            found.setdefault((source, version), set()).add(name)
    return found


def updates(run=_run):
    return {line.split("/")[0] for line in run("apt", "list", "--upgradable").splitlines() if "/" in line}


def flaws(ecosystem, packages, get=_get):
    """The known flaws of each package, following the pages of long answers."""
    found = {p: set() for p in packages}
    asked = [(p, None) for p in packages]
    for _ in range(MAX_PAGES):
        again = []
        for i in range(0, len(asked), 500):
            part = asked[i:i + 500]
            queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version} | ({"page_token": page} if page else {})
                       for (name, version), page in part]
            for (p, _), answer in zip(part, get(OSV, {"queries": queries})["results"], strict=True):
                for v in answer.get("vulns", ()):
                    cve = CVE.search(v["id"])
                    found[p].add(cve.group(0) if cve else v["id"])
                if answer.get("next_page_token"):
                    again.append((p, answer["next_page_token"]))
        asked = again
        if not asked:
            break
    return found


def check(get=_get, run=_run, ecosystem=None):
    """Programs with flaws; first what attackers are using, then what has an update ready."""
    ecosystem = ecosystem or system()
    if not ecosystem:
        return None
    packages = installed(run)
    if not packages:
        return None
    exploited = {v["cveID"] for v in get(EXPLOITED)["vulnerabilities"]}
    ready = updates(run)
    rows = [{"name": name, "version": version, "flaws": sorted(ids), "exploited": sorted(ids & exploited),
             "update": bool(packages[name, version] & ready)}
            for (name, version), ids in flaws(ecosystem, packages, get).items() if ids]
    return sorted(rows, key=lambda r: (-len(r["exploited"]), not r["update"], -len(r["flaws"]), r["name"]))
