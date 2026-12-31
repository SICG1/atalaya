import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from atalaya import log, rules, watch
from atalaya.detector import Decision, Detector

DATA = Path(__file__).parent / "data" / "tools"
RULES = rules.load()
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def ev(path="/", status=200, agent=CHROME, source="203.0.113.9", t=0.0):
    return log.Event(source, t, "GET", log.clean_path(path), status, agent)


def feed(events, **kw):
    d = Detector(RULES, **kw)
    return [x for x in map(d.feed, events) if x]


class Rules(unittest.TestCase):
    def test_every_rule_proves_itself(self):
        self.assertEqual(rules.check(RULES), [])

    def test_a_counter_can_never_block(self):
        raw = dict(id="X", title="x", title_es="x", family="f", action="block", counter="agents", threshold=5, window=60)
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

    def test_own_proxy_is_not_blocked(self):
        g = self.guard()
        for i in range(300):
            g.detector.feed(ev(t=i))
        self.assertIn("proxy", g.handle(self.hit())["why"])
        self.assertEqual(self.fw.calls, [])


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
