"""Repeat the long measurement: 150 days of real traffic to secrepo.com, 237,184 requests. Takes some minutes.

python tests/real_traffic.py        prints every block, to be read by a person
"""
import gzip
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT.parent))
from atalaya import log, rules  # noqa: E402
from atalaya.detector import Detector  # noqa: E402

cache = ROOT / "data" / "secrepo"
cache.mkdir(exist_ok=True)
ruleset, total, blocks = rules.load(), 0, set()
for day in (ROOT / "data" / "secrepo-dates.txt").read_text().split():
    name = f"access.log.{day}.gz"
    if not (cache / name).exists():
        with urllib.request.urlopen(f"https://www.secrepo.com/self.logs/{name}", timeout=60) as r:
            (cache / name).write_bytes(r.read())
    detector = Detector(ruleset)
    with gzip.open(cache / name, "rt", encoding="utf-8", errors="replace") as f:
        for event in filter(None, map(log.parse, f)):
            total += 1
            d = detector.feed(event)
            if d and d.action == "block" and (day, d.source) not in blocks:
                blocks.add((day, d.source))
                print(day, d.source, *(f"[{r['rule']}] {r['evidence']!a}" for r in d.reasons))
print(f"{total} requests, {len(blocks)} blocked (address and day)")
