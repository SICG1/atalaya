import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path

from atalaya import i18n, log, rules, watch
from atalaya.detector import Decision, Detector

ROOT = Path(__file__).parent.parent
DATA = ROOT / "tests" / "data" / "tools"
RULES = rules.load()
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def ev(path="/", status=200, agent=CHROME, source="203.0.113.9", t=0.0):
    return log.Event(source, t, "GET", log.clean_path(path), status, agent)


def feed(events, **kw):
    d = Detector(RULES, **kw)
    return [x for x in map(d.feed, events) if x]


class Languages(unittest.TestCase):
    def tearDown(self):
        i18n.use("en")

    def test_every_language_is_complete(self):
        english = i18n._read("en")["messages"]
        for code in i18n.LANGUAGES:
            with self.subTest(code):
                data = i18n._read(code)
                self.assertEqual(list(data["messages"]), list(english))
                for key, text in data["messages"].items():
                    self.assertEqual(sorted(re.findall(r"{\w+}", text)), sorted(re.findall(r"{\w+}", english[key])), key)
                if code != "en":
                    self.assertEqual(set(data["rules"]), {r.id for r in RULES})

    def test_every_language_has_its_guide_with_the_same_commands(self):
        def commands(name):
            return re.findall(r"^```bash\n(.*?)^```", (ROOT / name).read_text(encoding="utf-8"), re.M | re.S)

        for code in i18n.LANGUAGES:
            with self.subTest(code):
                self.assertEqual(commands("README.md" if code == "en" else f"README.{code}.md"), commands("README.md"))

    def test_the_language_can_be_chosen(self):
        self.assertEqual(i18n.pick({"LANG": "es_CL.UTF-8"}), "es")
        self.assertEqual(i18n.pick({"LANG": "es_CL.UTF-8", "ATALAYA_LANG": "ja"}), "ja")
        self.assertEqual(i18n.pick({"LANG": "C.UTF-8"}), "en")
        i18n.use("es")
        d = feed([ev("/", agent="sqlmap/1.8")])[0]
        self.assertEqual(d.reasons[0]["title"], "Un escáner ofensivo dice su nombre")


class Rules(unittest.TestCase):
    def test_every_rule_proves_itself(self):
        self.assertEqual(rules.check(RULES), [])

    def test_only_the_agent_can_block_on_its_own(self):
        for field in ("path", "referer"):
            with self.assertRaises(ValueError):
                rules._build(dict(id="X", title="x", family="f", action="block", field=field, pattern="x"))

    def test_a_counter_can_never_block(self):
        raw = dict(id="X", title="x", family="f", action="block", counter="agents", threshold=5, window=60)
        with self.assertRaises(ValueError):
            rules._build(raw)


class Log(unittest.TestCase):
    def test_encoded_payload_is_uncovered(self):
        self.assertEqual(log.clean_path("/%252eenv"), "/.env")

    def test_ipv6_is_counted_by_network(self):
        self.assertEqual(log.source_of("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64")

    def test_unescaped_quotes_do_not_hide_a_request(self):
        line = '203.0.113.9 - - [31/Dec/2026:15:54:27 +0000] "GET /a?x=\\\\"b HTTP/1.1" 404 9 "-" "sqlmap/1.10"\n'
        self.assertEqual(log.parse(line).agent, "sqlmap/1.10")

    def test_a_bracket_in_the_user_name_does_not_hide_a_request(self):
        for user in ("[", "a[b", "x] [y"):
            line = f'203.0.113.9 - {user} [31/Dec/2026:15:54:27 +0000] "GET /.env HTTP/1.1" 404 9 "-" "sqlmap/1.10"\n'
            self.assertEqual(log.parse(line).agent, "sqlmap/1.10", user)

    def test_server_escapes_are_undone(self):
        line = '203.0.113.9 - - [31/Dec/2026:15:54:27 +0000] "GET /?s=/Index/\\x5Cthink\\x5Capp/invokefunction HTTP/1.1" 404 9 "-" "-"\n'
        self.assertIn("\\think\\app/", log.parse(line).path)

    def test_a_long_header_does_not_hide_a_request(self):
        line = '203.0.113.9 - - [31/Dec/2026:15:54:27 +0000] "GET /.env HTTP/1.1" 404 9 "' + "\\x22" * 8000 + '" "sqlmap/1.10"\n'
        self.assertEqual(log.parse(line).agent, "sqlmap/1.10")

    def test_padding_does_not_push_an_attack_out_of_sight(self):
        line = f'203.0.113.9 - - [31/Dec/2026:15:54:27 +0000] "GET / HTTP/1.1" 200 9 "-" "{"a" * 9000} ARTEX-Pentest"\n'
        self.assertIn("ARTEX", log.parse(line).agent)

    def test_garbage_is_not_an_event(self):
        for line in ("", "hello", 'x - - [bad] "GET / HTTP/1.1" 200 1 "-" "-"'):
            self.assertIsNone(log.parse(line))


class Detection(unittest.TestCase):
    def test_real_tools_are_blocked(self):
        for file in sorted(DATA.glob("*.log")):
            with self.subTest(file.stem), open(file, encoding="utf-8", errors="replace") as f:
                found = feed(e for e in map(log.parse, f) if e)
                self.assertTrue(any(d.action == "block" for d in found))

    def test_behaviour_alone_never_blocks(self):
        crawl = [ev(f"/old/{i}.{'php' if i % 2 else 'asp'}", 404, f"bot {i % 30}", t=i * 0.1) for i in range(400)]
        self.assertEqual({d.action for d in feed(crawl)}, {"observe"})

    def test_two_different_signals_block(self):
        found = feed([ev("/.env", 404), ev("/?id=1 UNION SELECT 1,2", t=5)])
        self.assertEqual([d.action for d in found], ["observe", "block"])

    def test_one_request_forged_by_another_site_does_not_block(self):
        for path in ("/?x=hexstrikeXSSTest1", "/.env?x=<script>", "/.git/config?id=1 UNION SELECT 1"):
            self.assertNotIn("block", [d.action for d in feed([ev(path, 404)] * 3)], path)

    def test_repeating_the_last_path_does_not_undo_the_evidence(self):
        both = "/?id=1 UNION SELECT 1&f=/etc/passwd"
        found = feed([ev("/.env", 404), ev(both), ev(both)])
        self.assertIn("block", [d.action for d in found])

    def test_one_forged_request_and_broken_images_do_not_block(self):
        broken = [ev(f"/img/{i}.png", 404, t=i) for i in range(40)]
        self.assertNotIn("block", [d.action for d in feed([ev("/?q=<script>"), *broken])])

    def test_people_and_search_engines_are_not_blocked(self):
        broken = [ev(f"/img/{i}.png", 404, t=i) for i in range(40)]
        for first in ("/wp-login.php", "/xmlrpc.php?rsd", "/jenkins/", "/server-status", "/captcha/api.js?onload=listo"):
            self.assertNotIn("block", [d.action for d in feed([ev(first), *broken])], first)
        label = [e._replace(agent="ARTEX-Assessment/1.0") for e in broken]
        self.assertNotIn("block", [d.action for d in feed(label)])

    def test_a_clock_that_goes_back_does_not_blind_it(self):
        found = feed([ev(agent="sqlmap/1.10", t=1e6), ev(agent="sqlmap/1.10", t=0)])
        self.assertEqual([d.action for d in found], ["block", "block"])

    def test_no_request_can_freeze_it(self):
        hostile = ["/?q=union" + "/**/" * 2000, "/" + "<svg " * 1600, "/" + "../" * 2700, "/?q=" + "'or" * 2700,
                   "/?q=1 or " * 900, "/?q=" + "union(" * 1300, "/?q=" + "%252e" * 1600, "/?q=" + "{{ " * 2700,
                   "/phpunit/" * 900, "/setup.cgi?" * 700, "/?q=<script " * 700, "/.claude/" + "a." * 4000,
                   "(){" + " " * 8000, '" 200 1 "' * 900, "\\x22" * 24000, '"' * 8000]
        d = Detector(RULES)
        for path in hostile:
            line = f'203.0.113.9 - - [31/Dec/2026:15:54:27 +0000] "GET {path} HTTP/1.1" 404 9 "{path}" "{path}"\n'
            start = time.perf_counter()
            d.feed(log.parse(line))
            self.assertLess(time.perf_counter() - start, 0.3, path[:20])

    def test_old_signals_are_forgotten(self):
        found = feed([ev("/.env", 404), ev("/?id=1 UNION SELECT 1,2", t=5000)])
        self.assertNotIn("block", [d.action for d in found])

    def test_allowed_addresses_are_ignored(self):
        self.assertEqual(feed([ev(agent="sqlmap/1.10")], allow=["203.0.113.0/24"]), [])
        self.assertEqual(feed([ev(agent="sqlmap/1.10", source="127.0.0.1")]), [])

    def test_declared_assessment_only_observes(self):
        found = feed([ev(agent="ARTEX-Assessment/1.0 (engagement=FS-17)")])
        self.assertEqual([d.action for d in found], ["observe"])


class FakeFirewall:
    def __init__(self):
        self.calls = []

    def block(self, source, seconds):
        self.calls.append((source, seconds))


class Guarding(unittest.TestCase):
    def guard(self, block=True):
        self.fw, self.now = FakeFirewall(), 0
        return watch.Guard(Detector(RULES), block, io.StringIO(), lambda: self.now, self.fw)

    def hit(self, source="203.0.113.9"):
        return Decision(source, 0, "block", [])

    def test_observes_by_default(self):
        g = self.guard(block=False)
        self.assertFalse(g.handle(self.hit())["applied"])
        self.assertEqual(self.fw.calls, [])

    def test_block_grows_with_repetition_and_has_a_ceiling(self):
        g = self.guard()
        for _ in range(4):
            g.handle(self.hit())
        self.assertEqual([s for _, s in self.fw.calls], [3600, 14400, 57600, 86400])

    def test_hourly_limit(self):
        g = self.guard()
        for i in range(30):
            g.handle(self.hit(f"198.51.100.{i}"))
        self.assertEqual(len(self.fw.calls), watch.MAX_PER_HOUR)

    def test_internal_addresses_are_not_blocked(self):
        g = self.guard()
        self.assertIn("proxy", g.handle(self.hit("10.0.0.7"))["why"])
        self.assertEqual(self.fw.calls, [])

    def test_volume_does_not_buy_immunity(self):
        g = self.guard()
        for i in range(700):
            g.detector.feed(ev(t=i))
        self.assertTrue(g.handle(g.detector.feed(ev(agent="sqlmap/1.10", t=701)))["applied"])

    def test_a_refused_block_is_tried_again(self):
        g = self.guard(block=True)
        self.fw.block = lambda *a: (_ for _ in ()).throw(RuntimeError("nft: no"))
        self.assertFalse(g.handle(g.detector.feed(ev(agent="sqlmap/1.10")))["applied"])
        self.assertIsNone(g.detector.feed(ev(agent="sqlmap/1.10", t=5)))
        self.assertEqual(g.detector.feed(ev(agent="sqlmap/1.10", t=90)).action, "block")

    def test_strange_characters_do_not_stop_it(self):
        out = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
        g = watch.Guard(Detector(RULES), False, out)
        g.handle(g.detector.feed(ev("/.claude/\u6f22")))


class Following(unittest.TestCase):
    def test_survives_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, seen, done = Path(tmp, "a.log"), [], threading.Event()
            path.write_text("old\n")
            t = threading.Thread(target=lambda: seen.extend(watch.follow(path, done.is_set, 0.01)))
            t.start()
            time.sleep(0.1)
            with open(path, "a") as f:
                f.write("one\n")
            time.sleep(0.1)
            if os.name == "posix":
                path.rename(Path(tmp, "a.log.1"))
            path.write_text("2\n")
            time.sleep(0.2)
            done.set()
            t.join(5)
            self.assertEqual(seen, ["one\n", "2\n"])


if __name__ == "__main__":
    unittest.main()
