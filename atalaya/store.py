"""What the panel remembers: alerts, the requests that prove them, and what people did about them."""
import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert(id INTEGER PRIMARY KEY, source TEXT NOT NULL, first REAL NOT NULL, last REAL NOT NULL,
  attack INTEGER NOT NULL, tool TEXT, kind TEXT, maybe INTEGER, rules TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'new', owner TEXT NOT NULL DEFAULT '', created REAL NOT NULL, taken REAL, closed REAL,
  block TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS alert_last ON alert(last);
CREATE INDEX IF NOT EXISTS alert_source ON alert(source);
CREATE TABLE IF NOT EXISTS request(alert INTEGER NOT NULL, time REAL, method TEXT, path TEXT, status INTEGER, agent TEXT);
CREATE INDEX IF NOT EXISTS request_alert ON request(alert);
CREATE TABLE IF NOT EXISTS note(alert INTEGER NOT NULL, time REAL, who TEXT, what TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS note_alert ON note(alert);
CREATE TABLE IF NOT EXISTS minute(minute INTEGER PRIMARY KEY, requests INTEGER, errors INTEGER);
CREATE TABLE IF NOT EXISTS log(path TEXT PRIMARY KEY, time REAL);
CREATE TABLE IF NOT EXISTS file(root TEXT NOT NULL, path TEXT NOT NULL, mark TEXT NOT NULL, PRIMARY KEY(root, path)) WITHOUT ROWID;
"""
STATES = ("new", "open", "attack", "false")     # waiting, somebody has it, closed as an attack, closed as a false alarm
QUIET = 3600                                    # after an hour of silence, the same address opens another alert
MAX_REQUESTS = 300                              # per alert
COLUMNS = ("id, source, first, last, attack, tool, kind, maybe, rules, requests, state, owner, created, taken, closed, block")


def _like(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Store:
    def __init__(self, path=":memory:", only_read=False):
        self.lock = threading.RLock()
        name = Path(path).resolve().as_uri() + "?mode=ro" if only_read else path
        self.db = sqlite3.connect(name, check_same_thread=False, isolation_level=None, uri=only_read)
        self.db.row_factory = sqlite3.Row
        if only_read:
            self.db.execute("SELECT host FROM request LIMIT 1")       # say now, and not later, that it is not ours
            return
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        if "host" not in {r["name"] for r in self.db.execute("PRAGMA table_info(request)")}:       # made by an older version
            self.db.execute("ALTER TABLE request ADD COLUMN host TEXT NOT NULL DEFAULT ''")

    @contextmanager
    def batch(self):
        with self.lock:
            self.db.execute("BEGIN")
            try:
                yield
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def _all(self, sql, *values):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, values)]

    def _run(self, sql, *values):
        with self.lock:
            return self.db.execute(sql, values)

    # written by the engine

    def current(self, source, now):
        """The alert that is still alive for this address, if there is one."""
        found = self._all("SELECT id, requests FROM alert WHERE source=? AND last>=? AND state IN ('new','open') "
                          "ORDER BY id DESC LIMIT 1", source, now - QUIET)
        return found[0] if found else None

    def report(self, decision, tool, before):
        """Open an alert, or add what is new to the one that is open. `before` are the requests that led here."""
        now, attack = decision.time, decision.action != "observe"
        reasons = [{"rule": r["rule"], "evidence": r["evidence"], "time": now} for r in decision.reasons]
        name, kind, maybe = tool or (None, None, False)
        with self.lock:
            alert = self.current(decision.source, now)
            if alert is None:
                alert_id = self._run("INSERT INTO alert(source, first, last, attack, tool, kind, maybe, rules, created) "
                                     "VALUES(?,?,?,?,?,?,?,?,?)", decision.source, before[0].time if before else now, now,
                                     attack, name, kind, maybe, json.dumps(reasons), time.time()).lastrowid
                for e in before:
                    self.request(alert_id, e)
                return alert_id
            old = self._all("SELECT rules, attack, tool, maybe FROM alert WHERE id=?", alert["id"])[0]
            seen = {r["rule"]: r for r in json.loads(old["rules"])}
            for r in reasons:
                seen.setdefault(r["rule"], r)
            self._run("UPDATE alert SET rules=?, attack=? WHERE id=?", json.dumps(list(seen.values())),
                      attack or old["attack"], alert["id"])
            if name and (not old["tool"] or old["maybe"] and not maybe):
                self._run("UPDATE alert SET tool=?, kind=?, maybe=? WHERE id=?", name, kind, maybe, alert["id"])
            return alert["id"]

    def request(self, alert_id, e):
        self._run("UPDATE alert SET requests=requests+1, last=max(last, ?) WHERE id=?", e.time, alert_id)
        self._run("INSERT INTO request(alert, time, method, path, status, agent, host) SELECT ?,?,?,?,?,?,? WHERE (SELECT requests FROM alert WHERE id=?)<=?",
                  alert_id, e.time, e.method, e.path[:2000], e.status, e.agent[:500], e.host, alert_id, MAX_REQUESTS)

    def minutes(self, counts):
        for minute, (requests, errors) in counts.items():
            self._run("INSERT INTO minute VALUES(?,?,?) ON CONFLICT(minute) DO UPDATE SET "
                      "requests=requests+excluded.requests, errors=errors+excluded.errors", minute, requests, errors)

    def read_until(self, path, value=None):
        if value is not None:
            self._run("INSERT INTO log VALUES(?,?) ON CONFLICT(path) DO UPDATE SET time=max(time, excluded.time)", path, value)
        found = self._all("SELECT time FROM log WHERE path=?", path)
        return found[0]["time"] if found else 0.0

    def files(self, root):
        return self._all("SELECT path, mark FROM file WHERE root=?", root)

    def save_files(self, root, changed, gone):
        with self.batch():
            self.db.executemany("INSERT INTO file VALUES(?,?,?) ON CONFLICT(root, path) DO UPDATE SET mark=excluded.mark",
                                [(root, p, m) for p, m in changed.items()])
            self.db.executemany("DELETE FROM file WHERE root=? AND path=?", [(root, p) for p in gone])
            self.read_until("files:" + root, time.time())

    # used by people

    @staticmethod
    def _shape(row):
        row["rules"] = json.loads(row["rules"])
        return row

    def alerts(self, state="", text="", since=0.0, rule="", tool="", limit=200):
        sql, values = f"SELECT {COLUMNS} FROM alert WHERE last>=?", [since]
        if state == "waiting":
            sql += " AND state IN ('new','open')"
        elif state in STATES:
            sql, values = sql + " AND state=?", [*values, state]
        if rule:
            sql, values = sql + " AND rules LIKE ? ESCAPE '\\'", [*values, _like(f'"{rule}"')]
        if tool:
            sql, values = sql + " AND tool=?", [*values, tool]
        for word in text.split()[:6]:
            sql += (" AND (source LIKE ? ESCAPE '\\' OR tool LIKE ? ESCAPE '\\' OR owner LIKE ? ESCAPE '\\' OR EXISTS "
                    "(SELECT 1 FROM request WHERE alert=alert.id AND (path LIKE ? ESCAPE '\\' OR agent LIKE ? ESCAPE '\\')))")
            values += [_like(word)] * 5
        sql += " ORDER BY state IN ('new','open') DESC, attack DESC, last DESC LIMIT ?"
        return [self._shape(r) for r in self._all(sql, *values, min(int(limit), 1000))]

    def alert(self, alert_id):
        found = self._all(f"SELECT {COLUMNS} FROM alert WHERE id=?", alert_id)
        if not found:
            return None
        a = self._shape(found[0])
        a["lines"] = self._all("SELECT time, method, path, status, agent, host FROM request WHERE alert=? ORDER BY time, rowid", alert_id)
        a["door"] = any(line["method"] == "LOGIN" for line in a["lines"])
        a["notes"] = self._all("SELECT time, who, what, text FROM note WHERE alert=? ORDER BY time, rowid", alert_id)
        a["before"] = self._all("SELECT id, last, state, tool FROM alert WHERE source=? AND id<>? ORDER BY last DESC LIMIT 10",
                                a["source"], alert_id)
        return a

    def change(self, alert_id, who, state=None, text=""):
        with self.lock:
            found = self._all("SELECT state, taken FROM alert WHERE id=?", alert_id)
            if not found or (state and state not in STATES):
                return False
            now = time.time()
            if state:
                self._run("UPDATE alert SET state=?, owner=?, taken=coalesce(taken, ?), closed=? WHERE id=?", state,
                          "" if state == "new" else who, None if state == "new" else now,
                          now if state in ("attack", "false") else None, alert_id)
            self.note(alert_id, who, state or "note", text, now)
            return True

    def note(self, alert_id, who, what, text="", now=None):
        self._run("INSERT INTO note VALUES(?,?,?,?,?)", alert_id, now or time.time(), who[:60], what, text[:4000])

    def block(self, alert_id, value):
        self._run("UPDATE alert SET block=? WHERE id=?", value, alert_id)

    def summary(self, since, until, buckets=96):
        """Everything the horizon and the numbers need, in one answer."""
        size = max(60, (until - since) / buckets)
        ridge = [[0, 0] for _ in range(buckets)]
        for r in self._all("SELECT minute*60 AS t, requests, errors FROM minute WHERE minute>=? AND minute<=?",
                           int(since // 60), int(until // 60)):
            b = ridge[min(buckets - 1, max(0, int((r["t"] - since) / size)))]
            b[0] += r["requests"]
            b[1] += r["errors"]
        alerts = self._all("SELECT id, source, first, last, attack, tool, state, rules, owner, created, taken, closed, requests "
                           "FROM alert WHERE last>=? AND first<=? ORDER BY first LIMIT 5000", since, until)
        tools, rules, people = {}, {}, {}
        for a in alerts:
            bad = a["state"] == "false"
            t = tools.setdefault(a["tool"] or "", [0, 0])
            t[0], t[1] = t[0] + 1, t[1] + bad
            for r in json.loads(a.pop("rules")):
                n = rules.setdefault(r["rule"], [0, 0])
                n[0], n[1] = n[0] + 1, n[1] + bad
            if a["closed"] and a["owner"]:
                people[a["owner"]] = people.get(a["owner"], 0) + 1
        middle = lambda values: sorted(values)[len(values) // 2] if values else None
        return {"since": since, "until": until, "ridge": ridge, "alerts": alerts, "tools": tools, "rules": rules, "people": people,
                "take": middle([a["taken"] - a["created"] for a in alerts if a["taken"]]),
                "close": middle([a["closed"] - a["created"] for a in alerts if a["closed"]])}

    def forget(self, before):
        """Old alerts hold addresses of people, so they are not kept forever."""
        with self.batch():
            for table in ("request", "note"):
                self._run(f"DELETE FROM {table} WHERE alert IN (SELECT id FROM alert WHERE last<?)", before)
            self._run("DELETE FROM alert WHERE last<?", before)
            self._run("DELETE FROM minute WHERE minute<?", int(before // 60))
