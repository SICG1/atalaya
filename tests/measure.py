"""Compare this version with the last one. Fails if it detects later or raises more false alarms.

python tests/measure.py            compare with tests/baseline.json
python tests/measure.py --update   write a new baseline (review the difference before committing it)
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT.parent))
from atalaya import log, rules  # noqa: E402
from atalaya.detector import Detector  # noqa: E402

# Ten thousand real requests to a public site. Downloaded, never stored here: it holds visitors' addresses.
URL = "https://raw.githubusercontent.com/elastic/examples/6d86454ebb7a850bcd7e80abe86fe683370018a6/Common%20Data%20Formats/apache_logs/apache_logs"
SHA256 = "f15c31e905f86c7b4b6ab44aee74d0a2086dce89f010187d983edea7ef0364ef"


def run(lines):
    d, first, blocked, notices, n = Detector(rules.load()), None, set(), 0, 0
    for event in filter(None, map(log.parse, lines)):
        n += 1
        x = d.feed(event)
        if x and x.action == "block":
            first = first or n
            blocked.add(x.source)
        elif x:
            notices += 1
    return {"requests": n, "first_block": first, "blocked": len(blocked), "notices": notices}


def normal_traffic():
    cache = ROOT / "data" / "normal.log"
    if not cache.exists():
        with urllib.request.urlopen(URL, timeout=60) as r:
            data = r.read()
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise SystemExit("the downloaded traffic is not the expected file")
        cache.write_bytes(data)
    return cache.read_text(encoding="utf-8", errors="replace").splitlines()


def main():
    now = {"tools": {f.stem: run(f.read_text(encoding="utf-8", errors="replace").splitlines())["first_block"]
                     for f in sorted((ROOT / "data" / "tools").glob("*.log"))}}
    normal = run(normal_traffic())
    now["normal"] = {"blocked": normal["blocked"], "notices": normal["notices"]}
    now["read"] = normal["requests"]
    path = ROOT / "baseline.json"
    if "--update" in sys.argv:
        path.write_text(json.dumps(now, indent=2) + "\n", encoding="utf-8")
    before = json.loads(path.read_text(encoding="utf-8"))
    worse = []
    print(f"{'':24}{'before':>8}{'now':>8}")
    for tool, old in before["tools"].items():
        new = now["tools"].get(tool)
        print(f"{tool + ' (request no.)':24}{str(old):>8}{str(new):>8}")
        if old is not None and (new is None or new > old):
            worse.append(f"{tool} is blocked later, or not at all")
    for key, old in before["normal"].items():
        new = now["normal"][key]
        print(f"{'normal: ' + key:24}{old:>8}{new:>8}")
        if new > old:
            worse.append(f"more false alarms: {key}")
    if now["read"] < before["read"]:
        worse.append(f"only {now['read']} requests could be read, before {before['read']}")
    worse += [f"{t} is never blocked" for t, v in now["tools"].items() if v is None and t not in before["tools"]]
    print("\n".join(worse) or "not worse than the last version")
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
