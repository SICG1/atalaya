import re
import time
import unittest

from atalaya import flaws, log, rules
from atalaya.detector import Detector

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
SETUP, GOFORM, UPLOAD = "/phpmyadmin/scripts/setup.php", "/goform/set_prohibiting", "/vendor/htmlawed/htmlawed/htmlawedtest.php"


def ask(d, path, status=404, agent="curl/8.5", t=0.0):
    return d.feed(log.Event("203.0.113.9", t, "GET", log.clean_path(path), status, agent, "-"))


def told(decision):
    return {r["rule"]: r["evidence"] for r in decision.reasons} if decision else {}


class Flaws(unittest.TestCase):
    def setUp(self):
        self.d = Detector(rules.load())

    def test_every_line_can_be_read(self):
        for page, rest in flaws.table().items():
            alone, names, maker, codes = rest.split("\t")
            self.assertRegex(page, r"^/[^\s?]+$")
            self.assertEqual(page, page.lower())
            self.assertTrue(alone == "?" or names, page)
            self.assertRegex(codes, r"^CVE-\d{4}-\d+!?( CVE-\d{4}-\d+!?)*$")
        self.assertGreater(len(flaws.table()), 30000)

    def test_it_says_which_flaw(self):
        self.assertIn("CVE-", told(ask(self.d, "/shop" + SETUP))["AT-0037"])
        self.assertIn("AT-0038", told(ask(self.d, GOFORM)), "CISA says that it is being exploited")

    def test_who_has_the_program_can_use_it(self):
        for path in (SETUP, GOFORM, UPLOAD, "/wp-content/plugins/woocommerce/assets/a.js"):
            self.assertNotIn("AT-0037", told(ask(self.d, path, 200, BROWSER)), path)

    def test_common_pages_say_nothing(self):
        for path in ("/", "/index.php", "/login.php", "/admin/index.php", "/search.php", "/wp-admin/admin-ajax.php", "/wp-login.php", "/api/users",
                     "/account/delivery", "/cart/checkout", "/images/logo.png", "/blog/wp-content/plugins/"):
            self.assertIsNone(flaws.find(path, 404, False), path)

    def test_an_attack_on_the_known_parameter(self):
        page, names = next((p, r.split("\t")[1]) for p, r in flaws.table().items() if r.startswith("\t") and re.fullmatch(r"\w+", r.split("\t")[1]))
        self.assertIsNone(flaws.find(f"{page}?{names}=1", 200, False))
        self.assertIsNone(flaws.find(f"{page}?other=1", 200, True))
        self.assertTrue(flaws.find(f"{page}?{names}=1", 200, True))
        self.assertIn("AT-0037", told(ask(self.d, f"{page}?{names}=1+UNION+SELECT+1,2", 200)))

    def test_flaws_of_several_products(self):
        ask(self.d, GOFORM)
        ask(self.d, GOFORM + "?again", t=1)
        self.assertNotEqual(getattr(ask(self.d, UPLOAD, t=2), "action", None), "block")
        last = ask(self.d, "/wp-content/plugins/woocommerce/readme.txt", t=3)
        self.assertEqual((last.action, set(told(last))), ("block", {"AT-0039"}))

    def test_a_page_of_another_site_cannot_have_a_visitor_blocked(self):
        seen = [ask(self.d, p, agent=BROWSER, t=i) for i, p in enumerate((GOFORM, UPLOAD, "/wp-content/plugins/woocommerce/readme.txt"))]
        self.assertEqual({x.action for x in seen if x}, {"observe"})
        self.assertIn("AT-0049", told(seen[-1]))

    def test_two_forged_images_do_not_block_a_visitor(self):
        seen = [ask(self.d, "/plus/mytag_js.php?aid=" + str(i), agent=BROWSER, t=i) for i in range(3)]
        self.assertEqual({x.action for x in seen if x}, {"observe"})
        self.assertIn("AT-0037", told(seen[0]))

    def test_other_ways_to_write_the_same_page(self):
        for path in ("//goform//set_prohibiting", "/goform/./set_prohibiting", "/x/../goform/set_prohibiting", "/goform/set_prohibiting;a=1", "/GOFORM/Set_Prohibiting/",
                     "/goform;x/set_prohibiting"):
            self.assertTrue(flaws.find(path, 404, False), path)
        self.assertTrue(flaws.find("/wp-content//plugins/./woocommerce/readme.txt", 404, False))

    def test_a_search_engine_asks_for_old_pages(self):
        bot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        pages = (GOFORM, UPLOAD, "/wp-content/plugins/woocommerce/readme.txt")
        self.assertEqual([ask(self.d, p, agent=bot) for p in pages], [None] * 3)
        class Real:
            def __call__(self, source, agent):
                return False

            def verified(self, source, agent):
                return True
        real = Detector(rules.load(), impostor=Real())
        for i, page in enumerate(pages):           # links with attacks, left by somebody for it to follow
            self.assertNotEqual(getattr(ask(real, f"{page}?a=1+UNION+SELECT+{i}", agent=bot, t=i), "action", ""), "block")
        small = Detector(rules.load())
        self.assertEqual([ask(small, p, agent="anybot/1.0") for p in pages][-1].action, "block", "nobody can check this one")
        liar = Detector(rules.load(), impostor=lambda source, agent: True)
        self.assertEqual([ask(liar, p, agent=bot) for p in pages][-1].action, "block")

    def test_long_requests_cost_little(self):
        start = time.perf_counter()
        for path in ("/a" * 4000, "/wp-content/plugins/" * 400, "/a?" + "b&" * 4000, "/" * 8000):
            for _ in range(20):
                flaws.find(path, 404, True)
        self.assertLess(time.perf_counter() - start, 2)
