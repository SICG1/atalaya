"""Give a name to the tool behind a request, when it says it or copies a browser in a way we know."""
import re
import tomllib
from functools import lru_cache
from pathlib import Path

TOOLS = [(re.compile(x["pattern"], re.IGNORECASE), x["name"], x["kind"], x.get("maybe", False))
         for x in tomllib.loads(Path(__file__).with_name("tools.toml").read_text(encoding="utf-8"))["tool"]]


@lru_cache(4096)
def _find(agent):
    return next(((name, kind, maybe) for pattern, name, kind, maybe in TOOLS if pattern.search(agent)), None)


def identify(agent):
    """(name, kind, maybe) or None."""
    return _find(agent[:400])
