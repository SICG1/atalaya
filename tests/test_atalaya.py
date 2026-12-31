import socket
import io
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

from atalaya import addresses, crawlers, i18n, log, report, rules, watch
from atalaya.detector import Decision, Detector
from atalaya.nginx import Nginx
from atalaya.notify import Notifier

ROOT = Path(__file__).parent.parent
DATA = ROOT / "tests" / "data" / "tools"
RULES = rules.load()
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def ev(path="/", status=200, agent=CHROME, source="203.0.113.9", t=0.0, method="GET", referer="-"):
    return log.Event(source, t, method, log.clean_path(path), status, agent, referer)


def feed(events, **kw):
    d = Detector(RULES, **kw)
    return [x for x in map(d.feed, events) if x]


class Languages(unittest.TestCase):
    def tearDown(self):
        i18n.use("en")

    def test_every_language_is_complete(self):
        english, panel = i18n._read("en")["messages"], i18n._read("en")["panel"]
        for code in i18n.LANGUAGES:
            with self.subTest(code):
                data = i18n._read(code)
                self.assertEqual(list(data["messages"]), list(english))
                self.assertEqual(list(data["panel"]), list(panel))
                for words, want in ((data["messages"], english), (data["panel"], panel)):
                    for key, text in words.items():
                        self.assertEqual(sorted(re.findall(r"{\w+}", text)), sorted(re.findall(r"{\w+}", want[key])), key)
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

    def test_a_counter_that_only_proves_automation_can_never_block(self):
        for counter in rules.COUNTERS - rules.BLOCKING_COUNTERS:
            with self.assertRaises(ValueError):
                rules._build(dict(id="X", title="x", family="f", action="block", counter=counter, threshold=5, window=60))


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

    def test_json_logs_say_the_same(self):
        caddy = {"ts": 1798722000.5, "request": {"remote_ip": "10.0.0.1", "client_ip": "203.0.113.9", "method": "GET",
                 "uri": "/.env", "headers": {"User-Agent": ["sqlmap/1.10"], "Referer": ["https://example.org/"]}}, "status": 404}
        traefik = {"ClientHost": "203.0.113.9", "DownstreamStatus": 404, "RequestMethod": "GET", "RequestPath": "/.env",
                   "StartUTC": "2026-12-31T13:00:00.500000000Z", "request_User-Agent": "sqlmap/1.10",
                   "request_Referer": "https://example.org/"}
        nginx = {"remote_addr": "203.0.113.9", "time_iso8601": "2026-12-31T13:00:00.5+00:00", "status": "404",
                 "request": "GET /.env HTTP/1.1", "http_user_agent": "sqlmap/1.10", "http_referer": "https://example.org/"}
        want = log.Event("203.0.113.9", 1798722000.5, "GET", "/.env", 404, "sqlmap/1.10", "https://example.org/")
        for name, line in dict(caddy=caddy, traefik=traefik, nginx=nginx).items():
            self.assertEqual(log.parse(json.dumps(line)), want, name)

    def test_a_quote_or_a_long_header_does_not_hide_a_json_request(self):
        line = (r'{"remote_addr":"203.0.113.9","time_iso8601":"2026-12-31T13:00:00+00:00","request":"GET /a\x5Cb HTTP/1.1",'
                r'"status":"404","http_user_agent":"sqlmap\x22%s"}')
        self.assertEqual(log.parse(line % "").agent, 'sqlmap"')
        self.assertTrue(log.parse(line % ("A" * 1_000_000)).agent.startswith("sqlmap"))

    def test_strange_json_is_not_an_event(self):
        for line in ("{", "{}", '{"request": 5, "status": 200}', '{"a":' * 5000, '{"ts": 1e999, "status": 1}',
                     '{"ClientHost": "x", "StartUTC": 1, "RequestPath": "/", "DownstreamStatus": 200}'):
            self.assertIsNone(log.parse(line), line[:40])

    def test_garbage_is_not_an_event(self):
        for line in ("", "hello", 'x - - [bad] "GET / HTTP/1.1" 200 1 "-" "-"'):
            self.assertIsNone(log.parse(line))


class Detection(unittest.TestCase):
    def test_real_tools_are_blocked(self):
        for file in sorted(DATA.glob("*.log")):
            with self.subTest(file.stem), open(file, encoding="utf-8", errors="replace") as f:
                found = feed(e for e in map(log.parse, f) if e)
                self.assertTrue(any(d.action == "block" for d in found))

    def test_guessing_pages_blocks(self):
        words = "admin panel old new shop test dev api beta data user login portal intranet mail store demo lab docs app".split()
        guesses = [ev(f"/{w}/", 404, "okhttp/3.3.1", t=i) for i, w in enumerate(words)]
        self.assertEqual([d.action for d in feed(guesses)], ["block"])
        slow = [e._replace(time=i * 10) for i, e in enumerate(guesses)]
        engine = [e._replace(agent="Mozilla/5.0 (compatible; Googlebot/2.1)") for e in guesses]
        broken_menu = [e._replace(referer="https://example.org/") for e in guesses]
        expired_session = [e._replace(status=401) for e in guesses]
        forged = [e._replace(agent=CHROME) for e in guesses]     # images in a page of another site
        for name, events in dict(slow=slow, forged=forged, engine=engine, menu=broken_menu, session=expired_session).items():
            self.assertNotIn("block", [d.action for d in feed(events)], name)

    def test_repeated_attacks_block(self):
        attacks = [ev(f"/?q=<script>alert({'x' * i})</script>", agent="curl/8.5.0", t=i) for i in range(1, 30)]
        self.assertIn("block", [d.action for d in feed(attacks)])
        for innocent in (CHROME, "Mozilla/5.0 (compatible; Googlebot/2.1)"):
            self.assertNotIn("block", [d.action for d in feed([e._replace(agent=innocent) for e in attacks])])
        invented = [e._replace(agent="InventedBot/1.0") for e in attacks]
        self.assertIn("block", [d.action for d in feed(invented)])

    def test_many_parameter_names_are_noticed(self):
        names = ["".join(chr(97 + int(c)) for c in str(i)) for i in range(300)]
        found = feed([ev("/a?" + "&".join(f"{n}=1" for n in names[i : i + 50]), t=i / 50) for i in range(0, 300, 50)])
        self.assertEqual([r["rule"] for d in found for r in d.reasons], ["AT-0048"])

    def test_many_passwords_block(self):
        tries = [ev("/account/login", 401, "python-requests/2.32", t=i, method="POST") for i in range(40)]
        self.assertIn("block", [d.action for d in feed(tries)])
        browser = feed([e._replace(agent=CHROME) for e in tries])
        self.assertEqual({d.action for d in browser}, {"observe"})
        self.assertIn("AT-0046", [r["rule"] for d in browser for r in d.reasons])
        self.assertEqual(feed(tries[:10]), [])                                       # somebody who forgot it
        self.assertEqual(feed([e._replace(path="/api/feed") for e in tries]), [])    # a tab whose session expired

    def test_a_known_attacker_is_blocked_at_its_first_attack(self):
        known = [ipaddress.ip_network("203.0.113.0/24")]
        self.assertEqual({d.action for d in feed([ev(t=i) for i in range(50)], known=known)}, {"observe"})
        attack = [ev("/?id=1 UNION SELECT 1,2")]
        self.assertNotIn("block", [d.action for d in feed(attack)])
        self.assertIn("block", [d.action for d in feed(attack, known=known)])

    def test_flaws_of_security_devices_block_when_tried_together(self):
        found = feed([ev("/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession", 404),
                      ev("/.env", 404, t=1)])
        self.assertIn("block", [d.action for d in found])

    def test_behaviour_that_people_also_show_never_blocks(self):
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

    def block(self, source, seconds, login=False):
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


class Crawlers(unittest.TestCase):
    names = {"66.249.66.1": "crawl-66-249-66-1.googlebot.com", "203.0.113.9": "googlebot.com.evil.example",
             "203.0.113.10": "crawl-66-249-66-1.googlebot.com"}      # the last one lies in its own reverse DNS

    def check(self, address, agent="Googlebot/2.1"):
        return crawlers.genuine(address, agent, lambda a: (self.names[a],), lambda n, p: [(0, 0, 0, "", ("66.249.66.1", 0))])

    def test_the_dns_says_who_is_a_search_engine(self):
        self.assertEqual([self.check(a) for a in self.names], [True, False, False])
        self.assertIsNone(self.check("203.0.113.9", "SmallBot/1.0"))

    def test_an_impostor_loses_the_privilege(self):
        guesses = [ev(f"/p{'x' * i}/", 404, "Googlebot/2.1", t=i / 9) for i in range(40)]
        self.assertNotIn("block", [d.action for d in feed(guesses)])
        self.assertIn("block", [d.action for d in feed(guesses, impostor=lambda source, agent: True)])
        late = iter([False] * 25 + [True] * 99)            # the DNS answers after 25 requests
        self.assertIn("block", [d.action for d in feed(guesses, impostor=lambda source, agent: next(late))])

    def ask(self, who, address, agent="Googlebot"):
        who(address, agent)
        for _ in range(500):
            if not who.waiting:
                break
            time.sleep(0.01)
        return who(address, agent)

    def test_a_slow_dns_does_not_stop_the_watch(self):
        wait = threading.Event()
        who = crawlers.Impostors(lambda address, agent: wait.wait(5) and False)
        self.assertFalse(who("203.0.113.9", "Googlebot"))
        wait.set()
        self.assertTrue(self.ask(who, "203.0.113.9"))

    def test_each_name_is_checked_apart(self):
        who = crawlers.Impostors(lambda address, agent: False)
        self.assertFalse(self.ask(who, "203.0.113.9", "SmallBot/1.0"))       # nobody can check it: it must not hide the next
        self.assertTrue(self.ask(who, "203.0.113.9"))

    def test_only_a_clear_answer_condemns(self):
        def fail(kind, code):
            def lookup(*_):
                raise kind(code, "")
            return lookup
        forward = lambda code: crawlers.genuine("66.249.66.1", "Googlebot", lambda a: (self.names[a],), fail(socket.gaierror, code))
        reverse = lambda code: crawlers.genuine("66.249.66.1", "Googlebot", fail(socket.herror, code))
        self.assertEqual([forward(-2), forward(-3), reverse(1), reverse(2)], [False, None, False, None])

    def test_an_unanswered_question_is_asked_again(self):
        now, answers = [0], iter([None, False])
        who = crawlers.Impostors(lambda address, agent: next(answers), clock=lambda: now[0])
        self.assertFalse(self.ask(who, "203.0.113.9"))
        now[0] = 61
        self.assertTrue(self.ask(who, "203.0.113.9"))

    def test_ipv6_is_checked_with_its_whole_address(self):
        e = log.parse('2001:db8::7 - - [31/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Googlebot/2.1"')
        self.assertEqual((e.source, e.address), ("2001:db8::/64", "2001:db8::7"))


class Addresses(unittest.TestCase):
    def test_lists_and_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "list.txt")
            path.write_text("# list\n203.0.113.0/24 ; SBL1\n198.51.100.7\n\n2001:db8:1:2::5\n")
            known = addresses.Lookup(addresses.read(path))
        for source, there in {"203.0.113.9/32": True, "198.51.100.7/32": True, "198.51.100.8/32": False,
                              "2001:db8:1:2::/64": True, "2001:db8:1:3::/64": False}.items():
            self.assertEqual(source in known, there, source)


class BlockingInNginx(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now, self.ran, self.code = 1000, [], 0
        self.path = Path(self.tmp.name, "blocked.conf")
        self.wall = Nginx(self.path, lambda: self.now, self.command)

    def command(self, words, **kw):
        self.ran.append(words)
        return types.SimpleNamespace(returncode=self.code, stderr="broken")

    def test_blocks_expire_and_are_removed(self):
        self.wall.block("203.0.113.9", 60)
        self.wall.block("2001:db8::/64", 600)
        self.assertIn("deny 203.0.113.9;", self.path.read_text())
        self.now += 61
        self.wall.expire()
        self.assertEqual(self.wall.blocked(), [("2001:db8::/64", 539)])
        reloads = len(self.ran)
        self.wall.expire()
        self.assertEqual(len(self.ran), reloads, "without a change it does not touch the server")
        self.wall.unblock("2001:db8::/64")
        self.assertNotIn("deny", self.path.read_text())

    def test_one_attacker_does_not_spend_the_hourly_limit(self):
        guard = watch.Guard(Detector(RULES), True, io.StringIO(), lambda: self.now, self.wall)
        for second in range(3700):          # nginx logs each 403 while the block lasts
            self.now = 1000 + second
            decision = guard.detector.feed(ev(agent="sqlmap/1.10", status=403, t=self.now))
            if decision:
                guard.handle(decision)
            if second == 3500:
                self.assertEqual(len(guard.applied), 1)
        self.assertEqual(sum(guard.history.values()), 2, "it is blocked again as soon as the first block ends")

    def test_a_refused_file_is_taken_back(self):
        self.wall.block("203.0.113.9", 60)
        before, self.code = self.path.read_text(), 1
        with self.assertRaises(RuntimeError):
            self.wall.block("203.0.113.10", 60)
        self.assertEqual(self.path.read_text(), before)
        self.assertEqual(self.ran[-1], ["nginx", "-t"], "it does not reload a file that nginx refuses")


class Telling(unittest.TestCase):
    def test_each_block_is_sent_and_a_failure_does_not_stop_it(self):
        sent = []

        def opener(request, timeout):
            sent.append(json.loads(request.data))
            if len(sent) == 1:
                raise OSError("no network")
            return io.BytesIO()
        tell = Notifier("https://chat.example.org/hook", opener)
        guard = watch.Guard(Detector(RULES), True, io.StringIO(), lambda: 0, FakeFirewall(), tell)
        guard.handle(Decision("203.0.113.9", 0, "block", [{"title": "a"}]))
        guard.handle(Decision("203.0.113.10", 0, "block", [{"title": "b"}]))
        guard.handle(Decision("203.0.113.11", 0, "observe", [{"title": "c"}]))
        tell.waiting.join()
        self.assertEqual(sent, [{"text": "Atalaya: 203.0.113.9 - a"}, {"text": "Atalaya: 203.0.113.10 - b"}])

    def test_the_address_must_be_encrypted(self):
        with self.assertRaises(ValueError):
            Notifier("http://chat.example.org/hook")

    def test_the_report_does_not_run_what_the_attacker_wrote(self):
        found = feed([ev("/.env", 404), ev("/?q=<script>alert(1)</script>&id=1 UNION SELECT 1", t=5)])
        page = report.page(found, 2, 0)
        self.assertIn("203.0.113.9", page)
        self.assertNotIn("<script", page)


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
            time.sleep(1)
            done.set()
            t.join(5)
            self.assertEqual(seen, ["one\n", "2\n"])


if __name__ == "__main__":
    unittest.main()
