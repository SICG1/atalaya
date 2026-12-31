import http.client
import io
import ipaddress
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from atalaya import panel, rules, tools, watch
from atalaya.detector import Detector
from atalaya.store import Store
from test_atalaya import CHROME, FakeFirewall, ev

ATTACKER, VISITOR = "203.0.113.9", "198.51.100.7"


def line(source, path, agent, status=404, when="31/Dec/2026:13:00:00 +0000"):
    return f'{source} - - [{when}] "GET {path} HTTP/1.1" {status} 10 "-" "{agent}"\n'


class Wall(FakeFirewall):
    def blocked(self):
        return [(s, 60) for s, _ in self.calls]

    def unblock(self, source):
        self.calls = [c for c in self.calls if c[0] != source]


def engine(store=None, block=False, paths=()):
    detector = Detector(rules.load())
    guard = watch.Guard(detector, block, io.StringIO(), fw=Wall())
    return panel.Engine(store or Store(), detector, guard, list(paths))


class Alerts(unittest.TestCase):
    def test_one_alert_tells_the_whole_story(self):
        e = engine(block=True)
        now = time.time()
        for i, (path, agent) in enumerate([("/", CHROME), ("/a", CHROME), ("/?id=1", "sqlmap/1.10"), ("/?id=2", "sqlmap/1.10")]):
            e.feed(ev(path, agent=agent, t=now + i))
        e.feed(ev("/", source=VISITOR, t=now))
        [a] = e.store.alerts()
        full = e.store.alert(a["id"])
        self.assertEqual((a["source"], a["tool"], a["kind"], a["attack"], a["requests"], a["block"]),
                         (ATTACKER, "sqlmap", "injection", 1, 4, "on"))
        self.assertEqual([r["path"] for r in full["lines"]], ["/", "/a", "/?id=1", "/?id=2"], "also what came before")
        self.assertEqual([n["what"] for n in full["notes"]], ["block"])

    def test_people_take_and_close_and_a_later_attack_opens_another(self):
        e = engine()
        now = time.time()
        e.feed(ev(agent="sqlmap/1.10", t=now))
        first = e.store.alerts("waiting")[0]["id"]
        self.assertTrue(e.store.change(first, "Ana", "open"))
        self.assertTrue(e.store.change(first, "Ana", "false", "our own test"))
        self.assertFalse(e.store.change(first, "Ana", "nonsense"))
        self.assertEqual(e.store.alerts("waiting"), [])
        s = e.store.summary(now - 60, now + 60)
        self.assertEqual((s["rules"]["AT-0005"], s["people"]), ([1, 1], {"Ana": 1}))
        e.feed(ev(agent="sqlmap/1.10", t=now + 4000))
        self.assertEqual(len(e.store.alerts("waiting")), 1)
        self.assertEqual(len(e.store.alert(e.store.alerts("waiting")[0]["id"])["before"]), 1)

    def test_search_takes_signs_literally(self):
        e = engine()
        e.feed(ev("/a%25b_c", agent="sqlmap/1.10", t=time.time()))
        for text, there in {"sqlmap": 1, "a%b_c": 1, "a%c": 0, "' OR 1=1 --": 0, ATTACKER: 1}.items():
            self.assertEqual(len(e.store.alerts(text=text)), there, text)

    def test_a_restart_neither_repeats_nor_blocks_the_past(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "a.log")
            path.write_text(line(ATTACKER, "/", "sqlmap/1.10") + line(VISITOR, "/", CHROME, 200) + "garbage\n")
            store = Store()
            for _ in range(2):
                e = engine(store, block=True, paths=[str(path)])
                e.load(str(path))
                self.assertEqual(e.guard.fw.calls, [])
            [a] = store.alerts()
            self.assertEqual(a["requests"], 1)
            self.assertEqual(e.logs[str(path)]["unread"], 1)

    def test_whoever_goes_on_attacking_after_a_restart_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, now = Path(tmp, "a.log"), time.time()
            stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(now))
            path.write_text(line(ATTACKER, "/", "sqlmap/1.10", when=stamp))
            e = engine(block=True, paths=[str(path)])
            e.load(str(path))
            e.feed(ev("/b", agent="sqlmap/1.10", t=now + 5))
            self.assertEqual([s for s, _ in e.guard.fw.calls], [ATTACKER])

    def test_an_allowed_address_cannot_be_blocked_by_hand(self):
        e = engine(block=True)
        e.feed(ev(agent="sqlmap/1.10", t=time.time()), act=False)
        e.detector.allow = [ipaddress.ip_network("203.0.113.0/24")]
        self.assertEqual(e.block(e.store.alerts()[0]["id"], "Ana"), {"applied": False, "why": "allowed"})

    def test_old_alerts_are_forgotten(self):
        e = engine()
        e.feed(ev(agent="sqlmap/1.10", t=1000))
        e.store.forget(5000)
        self.assertEqual((e.store.alerts(), e.store._all("SELECT * FROM request")), ([], []))

    def test_a_spreadsheet_does_not_run_what_the_attacker_wrote(self):
        text = panel._csv([dict(id=1, source="=cmd()", first=0, last=0, attack=1, tool=None, rules=[], requests=1, state="new", owner="@x")])
        self.assertIn("'=cmd()", text)
        self.assertIn("'@x", text)


class Tools(unittest.TestCase):
    def test_each_tool_we_ran_is_recognized(self):
        names = {"kiterunner": "Kiterunner", "nmap": "Nmap", "hydra": "Hydra", "medusa": "Medusa", "davtest": "DAVTest", "x8": "x8",
                 "sqlmap": "sqlmap", "gobuster": "gobuster", "ffuf": "ffuf", "wfuzz": "Wfuzz", "feroxbuster": "feroxbuster",
                 "whatweb": "WhatWeb", "nikto": "Nikto", "nuclei": "Nuclei", "dirsearch": "dirsearch"}
        from atalaya import log
        for file, name in names.items():
            lines = (Path(__file__).parent / "data" / "tools" / f"{file}.log").read_text(encoding="utf-8", errors="replace").splitlines()
            found = {t[0] for t in (tools.identify(e.agent) for e in map(log.parse, lines) if e) if t}
            self.assertIn(name, found, file)

    def test_a_browser_is_not_a_tool(self):
        self.assertIsNone(tools.identify(CHROME))


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = engine(block=True)
        cls.engine.feed(ev("/<script>", agent="sqlmap/1.10", t=time.time()), act=False)
        probe = panel.server(cls.engine, 0, "")
        cls.port = probe.server_address[1]
        probe.server_close()
        cls.http = panel.server(cls.engine, cls.port, "the-key")
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    def ask(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        c.request(method, path, json.dumps(body) if body is not None else None, headers)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def login(self):
        r, _ = self.ask("POST", "/api/login", {"key": "the-key"}, X_Atalaya="1")
        self.assertEqual(r.status, 200)
        cookie = r.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return cookie.split(";")[0]

    def test_nothing_is_told_without_the_key(self):
        for path in ("/api/alerts", "/api/alert/1", "/api/summary", "/api/health", "/api/events", "/api/alerts.csv"):
            self.assertEqual(self.ask("GET", path)[0].status, 401, path)
            self.assertEqual(self.ask("GET", path, Cookie="atalaya=x")[0].status, 401, path)
        self.assertEqual(self.ask("POST", "/api/login", {"key": "no"}, X_Atalaya="1")[0].status, 401)
        self.assertEqual(self.ask("POST", "/api/unblock", {"source": ATTACKER}, X_Atalaya="1")[0].status, 401)

    def test_another_site_cannot_use_the_session(self):
        cookie = self.login()
        self.assertEqual(self.ask("GET", "/api/alerts", Cookie=cookie, Host="evil.example")[0].status, 403)
        self.assertEqual(self.ask("POST", "/api/alert/1", {"state": "false"}, Cookie=cookie)[0].status, 403)
        r, _ = self.ask("GET", "/")
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)

    def test_only_its_own_files_are_served(self):
        for path in ("/../store.py", "/panel.py", "/%2e%2e/store.py", "/locales/en.toml"):
            self.assertIn(self.ask("GET", path)[0].status, (401, 404), path)

    def test_a_person_works(self):
        cookie = self.login()
        post = lambda path, body: self.ask("POST", path, body, Cookie=cookie, X_Atalaya="1")
        [a] = json.loads(self.ask("GET", "/api/alerts?state=waiting", Cookie=cookie)[1])
        self.assertEqual(json.loads(post(f"/api/alert/{a['id']}/block", {"who": "Ana"})[1])["applied"], True)
        self.assertEqual(json.loads(self.ask("GET", "/api/health", Cookie=cookie)[1])["blocked"][0]["source"], ATTACKER)
        self.assertEqual(post("/api/unblock", {"who": "Ana", "source": ATTACKER})[0].status, 200)
        self.assertEqual(post(f"/api/alert/{a['id']}", {"who": "Ana", "state": "open", "text": "x"})[0].status, 200)
        full = json.loads(self.ask("GET", f"/api/alert/{a['id']}", Cookie=cookie)[1])
        self.assertEqual([n["what"] for n in full["notes"]], ["block", "unblock", "open"])

    def test_strange_requests_do_not_break_it(self):
        cookie = self.login()
        for path in ("/api/alert/x", "/api/alerts?since=x", "/api/summary?hours=nan", "/api/summary?hours=1e999&until=1e999",
                     "/api/alert/99999999999999999999999"):
            self.assertIn(self.ask("GET", path, Cookie=cookie)[0].status, (200, 400, 404), path)
        for body in ([], "x", {"state": {"a": 1}}):
            self.assertIn(self.ask("POST", "/api/alert/1", body, Cookie=cookie, X_Atalaya="1")[0].status, (200, 400, 404))


if __name__ == "__main__":
    unittest.main()
