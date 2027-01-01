import copy
import ipaddress
import json
import random
import unittest
from unittest import mock

from atalaya import log, network, rules, watch
from atalaya.detector import Detector

OUT, PC, SERVER = "203.0.113.9", "10.20.0.3", "10.20.0.2"


def eve(kind="alert", client=OUT, server=SERVER, t=0, name="ET EXPLOIT Example", severity=1, category="Attempted Administrator Privilege Gain", flow=None, **more):
    d = {"timestamp": f"2026-12-31T20:{t // 60:02}:{t % 60:02}.000000-0300", "event_type": kind, "flow_id": 1000 + t, "src_ip": client, "src_port": 40000,
         "dest_ip": server, "dest_port": 80, "proto": "TCP", "app_proto": "http",
         "flow": {"src_ip": client, "dest_ip": server, "src_port": 40000, "dest_port": 80, "pkts_toserver": 5, "pkts_toclient": 4} | (flow or {})}
    if kind == "alert":
        d["alert"] = {"signature": name, "severity": severity, "category": category}
    return json.dumps(d | more)


class Network(unittest.TestCase):
    def setUp(self):
        self.d = Detector(rules.load())

    def feed(self, *lines):
        return [(x.source, x.action, [r["rule"] for r in x.reasons]) if (x := self.d.feed(log.parse(line))) else None for line in lines]

    def test_an_attack_is_a_sign_and_three_block(self):
        self.assertEqual(self.feed(eve(), eve(t=5, name="ET EXPLOIT Other"), eve(t=9)), [(OUT, "observe", ["AT-0090"]), None, (OUT, "block", ["AT-0091"])])

    def test_one_request_with_many_alerts_does_not_block(self):
        seen = self.feed(*(eve(name=f"ET EXPLOIT {i}") for i in range(9)))
        self.assertEqual([x for x in seen if x], [(OUT, "observe", ["AT-0090"])])

    def test_who_could_be_innocent_is_not_blocked(self):
        browser = {"http": {"http_user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36"}}
        for more in (browser, {"proto": "UDP", "app_proto": "failed"}, {"app_proto": None, "flow": {"pkts_toclient": 0}},
                     {"app_proto": None, "flow": {"pkts_toclient": 1}}, {"app_proto": "failed", "flow": {"pkts_toclient": 1}}):
            self.setUp()
            flow = more.pop("flow", None)
            self.assertNotIn("block", [x[1] for x in self.feed(*(eve(t=i, flow=flow, **more) for i in range(9))) if x], more)

    def test_a_search_engine_that_follows_links_with_attacks(self):
        bot = {"http": {"http_user_agent": "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"}}
        lines = [eve(t=i, **bot) for i in range(9)]
        self.assertNotIn("block", [x[1] for x in self.feed(*lines) if x])
        self.d = Detector(rules.load(), impostor=lambda source, agent: True)
        self.assertIn("block", [x[1] for x in self.feed(*lines) if x], "the DNS says that it is not Bing")

    def test_the_name_of_the_program_changes_nothing(self):
        self.assertIn("block", [x[1] for x in self.feed(*(eve(t=i, http={"http_user_agent": "spoofable"}) for i in range(4))) if x])

    def test_the_method_cannot_pass_for_an_event_of_ours(self):
        attack = "/?a=1+UNION+SELECT+1,2"
        for kind in log.KINDS:
            for line in (f'203.0.113.9 - - [31/Dec/2026:20:00:00 -0300] "{kind} {attack} HTTP/1.1" 200 9 "-" "curl/8"',
                         eve("http", http={"url": attack, "http_method": kind, "status": 200, "http_user_agent": "curl/8"}),
                         f"2026-12-31 20:00:00 10.0.0.1 {kind} /a {attack[2:]} 443 - 203.0.113.9 curl/8 - 200 0 0 1"):
                self.setUp()
                self.assertEqual(self.feed(line)[0][2], ["AT-0030"], line)

    def test_an_alert_without_proof_does_not_add_up(self):
        web = [eve("http", t=i, http={"url": f"/a{i}?a=1+UNION+SELECT+1,2", "http_method": "GET", "status": 200, "http_user_agent": "curl/8"}) for i in range(3)]
        self.assertNotIn("block", [x[1] for x in self.feed(eve(proto="UDP", app_proto="failed"), *web) if x])

    def test_it_never_blocks_a_network_with_one_of_its_computers(self):
        mine = [ipaddress.ip_network("2001:db8:1::5"), ipaddress.ip_network("198.51.100.0/24")]
        with mock.patch.object(network, "_ours", lambda: mine):
            self.assertTrue(network.touches_ours(ipaddress.ip_network("2001:db8:1::/64")))
            self.assertTrue(network.touches_ours(ipaddress.ip_network("198.51.100.7")))
            self.assertFalse(network.touches_ours(ipaddress.ip_network("2001:db8:2::/64")))

    def test_an_infected_computer(self):
        home = dict(client=PC, server=OUT, name="ET MALWARE Example", category="Malware Command and Control Activity Detected")
        told = ("@" + PC, "alarm", ["AT-0092"])
        self.assertEqual(self.feed(eve(**home), eve(t=60, **home), eve(t=700, **home)), [told, None, told], "it calls home every minute")
        # The alert is about the answer: who started is in the flow.
        self.assertEqual(Detector(rules.load()).feed(log.parse(eve(**home, src_ip=OUT, dest_ip=PC))).source, "@" + PC)

    def test_an_attack_from_inside(self):
        self.assertEqual(self.feed(eve(client=PC)), [("@" + PC, "alarm", ["AT-0093"])])

    def test_what_says_nothing(self):
        lines = (eve(severity=3), eve(name="ET INFO Possible Web Crawl using Curl", severity=2), eve(client=PC, server=OUT), eve("dns"), eve("tls"), eve("flow"),
                 '{"timestamp": "2026-12-31T20:00:00.000000-0300", "event_type": "stats", "stats": {}}',
                 eve("http", client=PC, server=OUT, http={"url": "/?a=1 UNION SELECT 1", "http_method": "GET", "status": 200}))
        self.assertEqual(self.feed(*lines), [None] * len(lines))
        self.assertNotIn(None, map(log.parse, lines), "it must not say that it cannot read them")

    def test_the_websites_of_the_whole_network(self):
        line = eve("http", http={"url": "/?a=1+UNION+SELECT+1,2", "http_method": "GET", "status": 200, "http_user_agent": "curl/8"})
        self.assertEqual(self.feed(line)[0][2], ["AT-0030"])

    def test_a_scan(self):
        doors = [eve("flow", t=i // 4, flow={"dest_port": 1000 + i, "pkts_toserver": 1, "pkts_toclient": 1}, app_proto=None) for i in range(60)]
        self.assertEqual([x for x in self.feed(*doors) if x], [(OUT, "observe", ["AT-0094"])])
        same = [eve("flow", t=i // 4, flow={"pkts_toserver": 1, "pkts_toclient": 1}, app_proto=None) for i in range(60)]
        self.setUp()
        self.assertEqual([x for x in self.feed(*same) if x], [])

    def test_where_it_reads(self):
        self.assertEqual(watch.command("network:")[1][-1], network.FILE)
        self.assertEqual(watch.command("network:/srv/eve.json")[1][-1], "/srv/eve.json")
        with self.assertRaises(ValueError):
            watch.command("network:--help")

    def test_events_with_pieces_missing(self):
        """Whatever arrives, it goes on watching."""
        chance, whole = random.Random(7), [json.loads(x) for x in (eve(), eve("flow"), eve("http", http={"url": "/a", "http_method": "GET", "status": 200}))]
        for _ in range(4000):
            d = copy.deepcopy(chance.choice(whole))
            for _ in range(chance.randint(1, 3)):
                place = chance.choice([d, *(v for v in d.values() if isinstance(v, dict))])
                if place:
                    key = chance.choice(list(place))
                    if chance.random() < .5:
                        del place[key]
                    else:
                        place[key] = chance.choice((None, "", "x", -1, 10**30, [], {}, [1], {"a": 1}, True, 1.5, "::1", "999.1.1.1"))
            if event := log.parse(json.dumps(d)):
                self.d.feed(event)

    def test_broken_events(self):
        for line in ('{"event_type": "alert", "src_ip": "x", "dest_ip": "10.0.0.1", "timestamp": "a", "alert": {"signature": "a", "severity": 1}}',
                     '{"event_type": "alert", "src_ip": ["1"], "dest_ip": {}, "alert": 5}', '{"event_type": "flow", "src_ip": "1.1.1.1", "dest_ip": "10.0.0.1", "flow": 7}',
                     '{"event_type": "flow", "src_ip": "1.1.1.1", "dest_ip": "10.0.0.1", "flow": {"pkts_toserver": "a"}, "proto": "TCP"}'):
            log.parse(line)
