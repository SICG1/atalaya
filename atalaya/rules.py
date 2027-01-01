"""Load and validate rules. One TOML file per rule; each one carries its own proof."""
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

RULES_DIR = Path(__file__).parent / "rules"
FIELDS = {"agent", "path", "referer"}
HOST_FIELDS = {"system", "file", "program", "network"}     # what happens inside a server, not what a visitor asks
COUNTERS = {"failed_paths", "technologies", "agents", "known_address", "guessed_pages", "failed_logins",
            "browser_guesses", "browser_logins", "attack_paths", "parameters", "login_failures", "login_after_failures",
            "flaws", "exploited_flaws", "flaw_makers", "browser_flaws",
            "network_alerts", "network_attacks", "doors"}
LOGIN_COUNTERS = {"login_failures", "login_after_failures"}
BLOCKING_COUNTERS = {"guessed_pages", "failed_logins", "attack_paths", "flaw_makers", "network_attacks", *LOGIN_COUNTERS}   # browsers have their own counters, which only observe
ACTIONS = {"block", "observe", "alarm"}          # alarm: serious, but there is no address to block
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    family: str
    action: str
    field: str = ""
    pattern: re.Pattern | None = None
    counter: str = ""
    threshold: int = 0
    window: int = 0
    detects: tuple = ()
    ignores: tuple = ()
    technique: str = ""            # its number in MITRE ATT&CK


def load(directory=RULES_DIR):
    rules, seen = [], set()
    for file in sorted(Path(directory).glob("*.toml")):
        try:
            raw = tomllib.loads(file.read_text(encoding="utf-8"))
            rule = _build(raw)
        except (tomllib.TOMLDecodeError, KeyError, TypeError, ValueError, re.error) as e:
            raise ValueError(f"{file.name}: {e}") from e
        if rule.id in seen:
            raise ValueError(f"{file.name}: duplicated id {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    if not rules:
        raise ValueError(f"no rules found in {directory}")
    return rules


def _build(raw):
    if raw["action"] not in ACTIONS:
        raise ValueError(f"action must be one of {sorted(ACTIONS)}")
    raw = dict(raw, detects=tuple(raw.get("detects", ())), ignores=tuple(raw.get("ignores", ())))
    if raw.get("technique") and not TECHNIQUE.fullmatch(raw["technique"]):
        raise ValueError("technique must look like T1595.003")
    if (raw["action"] == "alarm") > (raw.get("field") in HOST_FIELDS):
        raise ValueError("an alarm is only for what happens inside a server")
    if "counter" in raw:
        least = 1 if raw["counter"] in ("known_address", "flaws", "exploited_flaws", "network_alerts") else 2
        if raw["counter"] not in COUNTERS or raw["threshold"] < least or raw["window"] < 1:
            raise ValueError("invalid counter, threshold or window")
        if raw["action"] == "block" and raw["counter"] not in BLOCKING_COUNTERS:
            raise ValueError("this counter proves automation, not an attack: it can only observe")
        return Rule(**raw)
    if raw["field"] not in FIELDS | HOST_FIELDS:
        raise ValueError(f"field must be one of {sorted(FIELDS | HOST_FIELDS)}")
    if raw["action"] == "block" and raw["field"] != "agent":
        raise ValueError("another site can forge the path and the referer: only the agent can block on its own")
    raw["pattern"] = re.compile(raw["pattern"], re.IGNORECASE)
    return Rule(**raw)


def check(rules):
    """Every pattern rule must match its attack examples and ignore its legitimate ones."""
    from .log import clean_path

    errors = []
    for r in rules:
        if r.counter:
            continue
        if len(r.detects) < 2 or len(r.ignores) < 2:
            errors.append(f"{r.id}: needs at least two examples in 'detects' and two in 'ignores'")
        prepare = clean_path if r.field in ("path", "referer") else str
        errors += [f"{r.id}: does not detect {s!r}" for s in r.detects if not r.pattern.search(prepare(s))]
        errors += [f"{r.id}: false alarm on {s!r}" for s in r.ignores if r.pattern.search(prepare(s))]
    return errors
