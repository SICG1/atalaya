"""Messages in the reader's language. One TOML file per language; English fills any gap."""
import os
import tomllib
from pathlib import Path

DIR = Path(__file__).parent / "locales"
LANGUAGES = sorted(f.stem for f in DIR.glob("*.toml"))


def _read(code):
    return tomllib.loads((DIR / f"{code}.toml").read_text(encoding="utf-8"))


_english = _read("en")["messages"]
_now, _code = {"messages": _english}, "en"


def pick(environment=os.environ):
    """ATALAYA_LANG first, then the language of the system."""
    for name in ("ATALAYA_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = environment.get(name)
        if value:
            code = value[:2].lower()
            return code if code in LANGUAGES else "en"
    return "en"


def use(code):
    global _now, _code
    _now, _code = _read(code), code


def language():
    return _code


def t(key, **values):
    return _now["messages"].get(key, _english[key]).format(**values)



def words(code):
    """What the panel needs to speak one language."""
    now = _read(code)
    return {"lang": code, "panel": _read("en")["panel"] | now.get("panel", {}), "rules": now.get("rules", {}),
            "languages": {c: _read(c)["messages"]["name"] for c in LANGUAGES}}


def title(rule):
    return _now.get("rules", {}).get(rule.id, rule.title)
