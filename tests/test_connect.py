import contextlib
import gzip
import io
import json
import os
import re
import socket
import socketserver
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from atalaya import __main__, connect, firewall, log, rules, walls, watch
from atalaya.detector import Decision, Detector
from test_atalaya import FakeFirewall

ALL = connect.load()
GUIDE = Path(__file__).parents[1].joinpath("docs/connectors.md").read_text(encoding="utf-8")
REASONS = [{"rule": "AT-0001", "title": "Says it is sqlmap", "evidence": 'x|y=z\n<b>"{key}"', "technique": "T1595.002"}]
BLOCK = connect.alert("203.0.113.9", "block", REASONS, 1798700000, True, "sqlmap", "web1", "Atalaya: 203.0.113.9 - Says it is sqlmap", 3600)
OPTIONS = {"chat": "-100", "room": "!a:b", "user": "ana@b.org", "channel": "sec", "topic": "t", "to": "U1", "dataset": "d", "project": "you/x",
           "team": "T", "alias": "a"}


@contextlib.contextmanager
def secret(**values):
    old = {k: os.environ.get(k) for k in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for k, v in old.items():
            os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)


class Web:
    """A server that keeps what it receives."""

    def __init__(self, test, status=200, headers=(), body=b"{}"):
        self.got = got = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                got.append((self.command, self.path, dict(self.headers), self.rfile.read(int(self.headers.get("Content-Length") or 0))))
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_PUT = do_DELETE = answer

            def log_message(self, *a):
                pass
        self.http = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, args=(0.01,), daemon=True).start()
        test.addCleanup(self.http.server_close)
        test.addCleanup(self.http.shutdown)


def place(name, url):
    needs = [n for n in ALL[name].get("needs", ()) if n != "key"]
    return f"{name}={url}#" + "&".join(f"{n}={OPTIONS[n]}" for n in [*needs, *(["user"] if name == "opensearch" else [])])


class Telling(unittest.TestCase):
    def send(self, name, a=BLOCK, **how):
        web = Web(self, **how)
        with secret(**{f"ATALAYA_{name.upper()}_KEY": "s3cret:/x"}):
            connect.Teller(place(name, web.url)).send(a)
        [(method, path, headers, body)] = web.got
        return method, path, headers, body

    def test_every_connector_is_complete(self):
        for name, c in ALL.items():
            self.assertTrue(c["title"] and c["docs"].startswith("https://") and c["example"], name)
            self.assertIn(c["does"], ("tell", "block"), name)
            self.assertIn(c["example"], GUIDE, "it is missing in docs/connectors.md")
            self.assertTrue(c["example"].partition("=")[0].partition("#")[0] == name or name == "webhook", name)

    def test_every_place_receives_the_alert(self):
        for name in (n for n, c in ALL.items() if c["does"] == "tell" and c.get("kind", "http") == "http"):
            with self.subTest(name):
                method, path, headers, body = self.send(name)
                text = body.decode()
                self.assertIn("203.0.113.9", text)
                self.assertNotRegex(text.replace("{key}", ""), r"\{[a-z]+\}")
                if ALL[name].get("format") != "form":
                    json.loads(text)
                if name != "telegram":
                    self.assertNotIn("s3cret", path, "addresses are written in the logs of others")
                if "key" in ALL[name].get("needs", ()):
                    self.assertTrue("s3cret" in path + text + str(headers) or "Basic " in str(headers))

    def test_some_of_them_in_detail(self):
        self.assertEqual(self.send("telegram")[1], "/bots3cret:%2Fx/sendMessage")
        self.assertEqual(json.loads(self.send("telegram")[3])["chat_id"], "-100")
        body = json.loads(self.send("pagerduty")[3])
        self.assertEqual((body["routing_key"], body["payload"]["severity"], body["payload"]["custom_details"]["tool"]), ("s3cret:/x", "error", "sqlmap"))
        method, path, headers, _ = self.send("matrix")
        self.assertRegex(method + path, r"^PUT/_matrix/client/v3/rooms/%21a:b/send/m.room.message/[0-9a-f]{24}$")
        self.assertEqual(self.send("gitlab")[1], "/api/v4/projects/you%2Fx/issues")
        self.assertIs(type(json.loads(self.send("ntfy")[3])["priority"]), int)
        self.assertEqual(json.loads(self.send("discord")[3])["allowed_mentions"], {"parse": []})

    def test_what_the_attacker_wrote_does_not_reach_the_chats(self):
        for name in ("slack", "discord", "mattermost", "teams", "telegram", "matrix", "zulip", "googlechat", "github", "gitlab", "jira"):
            self.assertNotIn(b"<b>", self.send(name)[3], name)
        self.assertIn(b"<b>", self.send("splunk")[3], "the investigation does need it")

    def test_without_a_key_there_is_no_empty_header(self):
        web = Web(self)
        connect.Teller("loki=" + web.url).send(BLOCK)
        self.assertNotIn("Authorization", web.got[0][2])

    def test_a_redirection_does_not_take_the_key(self):
        other = Web(self)
        with self.assertRaisesRegex(OSError, "HTTP 302"):
            self.send("splunk", status=302, headers=[("Location", other.url)])
        self.assertEqual(other.got, [])

    def test_an_error_does_not_show_the_key(self):
        with self.assertRaises(OSError) as e:
            self.send("splunk", status=403, body=b"bad token s3cret:/x")
        self.assertIn("bad token ***", str(e.exception))

    def test_mistakes_are_explained(self):
        for text, why in (("nothing=x", "atalaya connectors"), ("splunk=https://a.b", "ATALAYA_SPLUNK_KEY"), ("ntfy=https://a.b", "topic"),
                          ("slack", "slack="), ("slack=http://a.b/c", "https"), ("nginx=/x", "atalaya connectors")):
            with self.assertRaisesRegex(ValueError, why, msg=text):
                connect.Teller(text)

    def test_the_address_can_come_from_the_environment(self):
        with secret(ATALAYA_SLACK="https://hooks.example.org/a"):
            self.assertEqual(connect.Teller("slack").spec.value, "https://hooks.example.org/a")

    def test_it_tries_again_only_when_it_can_help(self):
        said = []
        for status, times in ((503, 3), (400, 1)):
            web = Web(self, status=status)
            tell = connect.Teller("slack=" + web.url, waits=(0, 0), log=said.append)
            tell(BLOCK)
            tell.waiting.join()
            self.assertEqual(len(web.got), times)
        self.assertEqual(len(said), 2)

    def test_only_who_asks_receives_everything(self):
        web, notice = Web(self), connect.alert("203.0.113.9", "observe", REASONS)
        for text, times in (("json=" + web.url, 0), (f"json={web.url}#all", 1)):
            tell = connect.Teller(text)
            tell(notice)
            tell.waiting.join()
            self.assertEqual(len(web.got), times)

    def test_misp_only_receives_addresses(self):
        web = Web(self)
        with secret(ATALAYA_MISP_KEY="k"):
            tell = connect.Teller("misp=" + web.url)
        for source in ("@web1", "2001:db8::/64"):
            tell(connect.alert(source, "alarm", REASONS))
        tell.waiting.join()
        self.assertEqual([json.loads(x[3])["values"] for x in web.got], [["2001:db8::"]])

    def test_cef_cannot_be_broken_from_outside(self):
        line = connect.cef(BLOCK)
        self.assertEqual(len(re.findall(r"(?<!\\)\|", line.partition(" src=")[0])), 7)
        self.assertNotIn("\n", line)
        self.assertIn(r"x|y\=z\n", line)

    def test_syslog(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, socket.create_server(("127.0.0.1", 0)) as c:
            s.bind(("127.0.0.1", 0))
            s.settimeout(5)
            c.settimeout(5)
            connect.Teller(f"syslog=udp://127.0.0.1:{s.getsockname()[1]}").send(BLOCK)
            self.assertRegex(s.recv(9000).decode(), r"^<84>1 2026-12-31T\d\d:\d\d:\d\dZ web1 atalaya - - - CEF:0\|Atalaya\|")
            connect.Teller(f"syslog=tcp://127.0.0.1:{c.getsockname()[1]}#format=json").send(BLOCK)
            with c.accept()[0] as other:
                line = other.makefile("rb").read()
            self.assertEqual(json.loads(line.split(b" - - - ")[1])["source"], "203.0.113.9")

    def test_email(self):
        with socket.create_server(("127.0.0.1", 0)) as c:
            got = []

            def serve():
                with c.accept()[0] as s, s.makefile("rwb", buffering=0) as f:
                    f.write(b"220 a\r\n")
                    reading = False
                    for line in f:
                        got.append(line.decode())
                        if reading and line != b".\r\n":
                            continue
                        reading = line.upper().startswith(b"DATA")
                        f.write(b"354 go\r\n" if reading else b"221 bye\r\n" if line.upper().startswith(b"QUIT") else b"250 ok\r\n")
                        if line.upper().startswith(b"QUIT"):
                            return
            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            connect.Teller(f"email=smtp://127.0.0.1:{c.getsockname()[1]}#to=soc@example.org").send(BLOCK)
            worker.join(5)
        self.assertIn("Subject: Atalaya: 203.0.113.9 - Says it is sqlmap", "".join(got))

    def test_the_guard_says_what_happened(self):
        told = []
        guard = watch.Guard(Detector(rules.load()), True, io.StringIO(), lambda: 0, FakeFirewall(), told.append)
        for action in ("block", "observe", "alarm"):
            guard.handle(Decision("203.0.113.9", 5, action, REASONS))
        self.assertEqual([(a["severity"], a["blocked"]) for a in told], [("high", True), ("info", False), ("critical", False)])


class Blocking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now, self.ran, self.fail = 1000, [], None
        env = secret(ATALAYA_STATE=self.tmp.name, ATALAYA_CLOUDFLARE_KEY="k", ATALAYA_OPNSENSE_KEY="k:s")
        env.__enter__()
        self.addCleanup(env.__exit__, None, None, None)

    def command(self, words, **kw):
        self.ran.append(words)
        return types.SimpleNamespace(returncode=int(self.fail is not None and self.fail in words), stderr="broken", stdout="")

    def wall(self, *specs, **how):
        return walls.build(specs, clock=lambda: self.now, run=self.command, **how)

    def test_nothing_asked_is_nftables(self):
        self.assertIs(walls.build([]), firewall)

    def test_every_command_undoes_what_it_did(self):
        for name in (n for n, c in ALL.items() if c.get("kind") == "command"):
            for login in (False, True):
                with self.subTest(name, login=login):
                    w = self.wall(name + "=jail" if "=" in ALL[name]["example"] else name)
                    w.setup()
                    self.ran.clear()
                    if ALL[name].get("only") == 4:
                        with self.assertRaisesRegex(RuntimeError, "IPv4"):
                            w.block("2001:db8::/64", 90, login)
                        self.assertEqual(self.ran, [])
                    net = "203.0.113.7" if ALL[name].get("only") == 4 else "2001:db8::/64"
                    note = w.block(net, 90, login)
                    self.assertEqual(bool(note), login and not ALL[name].get("door"), note)
                    done = len(self.ran)
                    self.assertTrue(all(net in " ".join(words) for words in self.ran) and done)
                    self.assertNotRegex(" ".join(map(" ".join, self.ran)), r"\{\w+\}")
                    self.assertEqual(w.blocked(), [(net, 90)])
                    self.now += 100
                    w.expire()
                    self.assertEqual(len(self.ran) > done, not ALL[name].get("forgets"))
                    self.assertEqual(json.loads(w.walls[0].state.read_text()), {})
                    w.block("203.0.113.9", 90, login)
                    w.unblock("203.0.113.9")
                    self.assertEqual(w.blocked(), [])

    def test_every_file(self):
        for name in (n for n, c in ALL.items() if c.get("kind") == "file"):
            with self.subTest(name):
                path = Path(self.tmp.name, name)
                w = self.wall(f"{name}={path}")
                w.setup()
                empty = path.read_text()
                w.block("203.0.113.9", 60)
                w.block("2001:db8::/64", 600)
                self.assertRegex(path.read_text(), r"203\.0\.113\.9;?\n.*2001:db8::/64;?\n")
                ran = len(self.ran)
                w.block("203.0.113.9", 60)
                self.assertEqual(len(self.ran), ran, "without a change it does not touch the server")
                self.now += 61
                w.expire()
                self.assertEqual(w.blocked(), [("2001:db8::/64", 539)])
                w.unblock_all()
                self.assertEqual(path.read_text(), empty)

    def test_an_empty_caddy_file_does_not_block_everybody(self):
        self.wall(f"caddy={self.tmp.name}/c").setup()
        self.assertNotIn("respond", Path(self.tmp.name, "c").read_text())

    def test_a_refused_file_is_taken_back(self):
        w, path = self.wall(f"nginx={self.tmp.name}/n"), Path(self.tmp.name, "n")
        w.block("203.0.113.9", 60)
        before, self.fail = path.read_text(), "-t"
        with self.assertRaises(RuntimeError):
            w.block("203.0.113.10", 60)
        self.assertEqual((path.read_text(), w.blocked()), (before, [("203.0.113.9", 60)]))
        self.assertEqual(self.ran[-1], ["nginx", "-t"], "it does not reload a file that nginx refuses")

    def test_one_attacker_does_not_spend_the_hourly_limit(self):
        from test_atalaya import RULES, ev
        guard = watch.Guard(Detector(RULES), True, io.StringIO(), lambda: self.now, self.wall(f"nginx={self.tmp.name}/n"))
        for second in range(3700):          # nginx logs each 403 while the block lasts
            self.now = 1000 + second
            decision = guard.detector.feed(ev(agent="sqlmap/1.10", status=403, t=self.now))
            if decision:
                guard.handle(decision)
            if second == 3500:
                self.assertEqual(len(guard.applied), 1)
        self.assertEqual(sum(guard.history.values()), 2, "it is blocked again as soon as the first block ends")

    def test_cloudflare(self):
        asked = []

        def opener(r, timeout):
            asked.append((r.method, r.full_url, r.data and json.loads(r.data), r.headers["Authorization"]))
            return io.BytesIO(b'{"result": {"id": "abc"}}')
        w = self.wall("cloudflare=zone1", opener=opener)
        w.block("203.0.113.9", 60)
        w.block("2001:db8::/64", 60)
        w.unblock("203.0.113.9")
        self.assertEqual([x["configuration"]["target"] for _, _, x, _ in asked if x], ["ip", "ip_range"])
        self.assertEqual(self.wall("cloudflare=zone2", opener=opener).blocked(), [], "another zone is another wall")
        self.assertEqual(asked[-1], ("DELETE", "https://api.cloudflare.com/client/v4/zones/zone1/firewall/access_rules/rules/abc", None, "Bearer k"))

    def test_aws_keeps_the_addresses_of_others(self):
        found = ["198.51.100.0/24"]

        def run(words, **kw):
            if "get-ip-set" in words:
                out = {"LockToken": "t", "IPSet": {"Addresses": list(found), "IPAddressVersion": "IPV4"}}
            else:
                found[:], out = [x for x in words[words.index("--addresses") + 1:] if x != "[]"], {}
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(out), stderr="")
        w = walls.build(["aws=bad/123#region=us-east-1"], clock=lambda: self.now, run=run)
        w.block("203.0.113.9", 60)
        self.assertEqual(found, ["198.51.100.0/24", "203.0.113.9/32"])
        with self.assertRaisesRegex(RuntimeError, "IPV4"):
            w.block("2001:db8::/64", 60)
        self.now += 61
        w.expire()
        self.assertEqual(found, ["198.51.100.0/24"])

    def test_a_wall_that_does_not_answer_does_not_stop_the_watcher(self):
        class Broken(FakeFirewall):
            expire = None

            def blocked(self):
                raise RuntimeError("no table")
        guard = watch.Guard(Detector(rules.load()), True, io.StringIO(), lambda: 0, Broken())
        self.assertTrue(guard.handle(Decision("203.0.113.9", 0, "block", REASONS))["applied"])

    def test_several_at_once(self):
        w = self.wall(f"list={self.tmp.name}/l", "ufw")
        self.fail = "ufw"
        self.assertIn("ufw: broken", w.block("203.0.113.9", 60), "one is enough, but it says which one failed")
        self.assertEqual(dict(w.blocked()), {"203.0.113.9": 60})
        with self.assertRaises(RuntimeError):
            self.wall("ufw").block("203.0.113.9", 60)

    def test_what_could_not_be_removed_is_tried_again(self):
        w = self.wall("ufw")
        w.block("203.0.113.9", 60)
        self.now, self.fail = self.now + 61, "delete"
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                w.expire()
        self.fail = None
        w.expire()
        self.assertEqual(self.ran[-1][:3], ["ufw", "delete", "deny"])

    def test_the_website_is_closed_also_when_the_door_cannot(self):
        path = Path(self.tmp.name, "n")
        guard = watch.Guard(Detector(rules.load()), True, io.StringIO(), lambda: self.now, self.wall(f"nginx={path}"))
        done = guard.handle(Decision("203.0.113.9", 0, "block", REASONS, "failed"))
        self.assertIn("deny 203.0.113.9;", path.read_text())
        self.assertIn("nftables", done["why"])


W3C = ("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent) cs(Referer)",
       "2026-12-31 12:00:00 203.0.113.9 GET /a+b.php id=1+UNION+SELECT+1 404 sqlmap/1.10+(x) -")
JSON = {
    "Cloudflare": {"ClientIP": "203.0.113.9", "EdgeStartTimestamp": 1798718400000000000, "ClientRequestMethod": "GET", "ClientRequestURI": "/a?id=1",
                   "EdgeResponseStatus": 404, "ClientRequestUserAgent": "sqlmap/1.10"},
    "AWS WAF": {"timestamp": 1798718400000, "action": "BLOCK", "responseCodeSent": 404, "httpRequest": {
        "clientIp": "203.0.113.9", "headers": [{"name": "Host", "value": "a"}, {"name": "user-agent", "value": "sqlmap/1.10"}], "uri": "/a", "args": "id=1",
        "httpMethod": "GET"}},
    "Google Cloud": {"timestamp": "2026-12-31T12:00:00.5Z", "httpRequest": {"requestMethod": "GET", "requestUrl": "https://a.example/a?id=1", "status": 404,
                                                                      "userAgent": "sqlmap/1.10", "remoteIp": "203.0.113.9"}},
    "Azure": {"timeStamp": "2026-12-31T12:00:00Z", "properties": {"clientIP": "203.0.113.9", "httpMethod": "GET", "requestUri": "/a", "httpStatus": 404,
                                                                "originalRequestUriWithArgs": "/a?id=1", "userAgent": "sqlmap/1.10"}},
    "Akamai": {"cliIP": "203.0.113.9", "reqTimeSec": "1798718400", "reqMethod": "GET", "reqPath": "/a", "queryStr": "id=1", "statusCode": "404", "UA": "sqlmap/1.10"},
    "Vercel": {"timestamp": 1798718400000, "proxy": {"clientIp": "203.0.113.9", "timestamp": 1798718400000, "method": "GET", "path": "/a?id=1", "statusCode": 404,
                                                  "userAgent": ["sqlmap/1.10"]}},
    "Istio": {"start_time": "2026-12-31T12:00:00.000Z", "downstream_remote_address": "203.0.113.9:41000", "method": "GET", "path": "/a?id=1", "response_code": 404,
              "user_agent": "sqlmap/1.10"},
    "Kong": {"client_ip": "203.0.113.9", "started_at": 1798718400000, "request": {"method": "GET", "uri": "/a?id=1", "headers": {"user-agent": "sqlmap/1.10"}},
             "response": {"status": 404}},
    "Suricata": {"timestamp": "2026-12-31T12:00:00.000000+0000", "event_type": "http", "src_ip": "203.0.113.9", "http": {
        "url": "/a?id=1", "http_user_agent": "sqlmap/1.10", "http_method": "GET", "status": 404}},
    "Zeek": {"ts": 1798718400.5, "id.orig_h": "203.0.113.9", "method": "GET", "uri": "/a?id=1", "status_code": 404, "user_agent": "sqlmap/1.10"},
    "ECS": {"@timestamp": "2026-12-31T12:00:00Z", "source": {"ip": "203.0.113.9"}, "http": {"request": {"method": "GET"}, "response": {"status_code": 404}},
            "url": {"original": "https://a.example/a?id=1"}, "user_agent": {"original": "sqlmap/1.10"}},
}
COMBINED = '203.0.113.9 - - [31/Dec/2026:12:00:00 +0000] "GET /a?id=1 HTTP/1.1" 404 5 "-" "sqlmap/1.10"'
LINES = {
    "AWS balancer": 'https 2026-12-31T12:00:00.186641Z app/my-lb/50dc6c 203.0.113.9:2817 10.0.0.1:80 0.086 0.048 0.037 404 404 0 57 '
                    '"GET https://www.example.com:443/a?id=1 HTTP/1.1" "sqlmap/1.10" ECDHE TLSv1.2 arn "Root=1"',
    "Nginx Proxy Manager": '[31/Dec/2026:12:00:00 +0000] - 404 404 - GET https a.example "/a?id=1" [Client 203.0.113.9] [Length 5] [Gzip -] [Sent-to 10.0.0.2] "sqlmap/1.10" "-"',
    "Docker": json.dumps({"log": COMBINED + "\n", "stream": "stdout", "time": "2026-12-31T12:00:01Z"}),
    "Kubernetes": "2026-12-31T12:00:01.123456789Z stdout F " + COMBINED,
    "CloudWatch": "2026-12-31T12:00:01 " + COMBINED,
    "syslog": "Dec 31 12:00:00 web1 nginx: " + COMBINED,
}


class Reading(unittest.TestCase):
    def good(self, e, name):
        self.assertIsNotNone(e, name)
        self.assertEqual((e.source, e.method, e.path, e.status, e.agent), ("203.0.113.9", "GET", "/a?id=1", 404, "sqlmap/1.10"), name)
        self.assertEqual(int(e.time), 1798718400, name)

    def test_json(self):
        for name, d in JSON.items():
            self.good(log.parse(json.dumps(d)), name)

    def test_text(self):
        for name, line in LINES.items():
            self.good(log.parse(line), name)

    def test_haproxy(self):
        line = ('Dec 31 12:00:00 lb haproxy[14389]: 203.0.113.9:33317 [31/Dec/2026:12:00:00.655] web~ app/srv1 10/0/30/69/109 404 2750 - - ---- 1/1/1/1/0 0/0 '
                '{a.example|sqlmap/1.10} "GET /a?id=1 HTTP/1.1"')
        e = log.parse(line)
        self.assertEqual((e.source, e.path, e.status, e.agent), ("203.0.113.9", "/a?id=1", 404, "sqlmap/1.10"))
        self.assertEqual(log.parse(line.replace("{a.example|sqlmap/1.10} ", "")).agent, "")
        self.assertEqual(log.parse(line.replace("203.0.113.9", "2001:db8::7")).source, "2001:db8::/64")

    def test_the_columns_come_from_the_file(self):
        read = log.Reader()
        self.assertIsNone(read(W3C[0]))
        e = read(W3C[1])
        self.assertEqual((e.source, e.status, e.agent, int(e.time)), ("203.0.113.9", 404, "sqlmap/1.10 (x)", 1798718400))
        self.assertIn("UNION SELECT", e.path.replace("+", " "))
        iis = "2026-12-31 12:00:00 10.0.0.1 GET /a id=1 80 - 203.0.113.9 sqlmap/1.10 - 404 0 2 15"
        self.good(log.parse(iis), "IIS")
        cloudfront = log.Reader()
        cloudfront("#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query")
        self.good(cloudfront("2026-12-31\t12:00:00\tLAX1\t392\t203.0.113.9\tGET\tx.cloudfront.net\t/a\t404\t-\tsqlmap/1.10\tid=1\n"), "CloudFront")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "u.log")
            path.write_text("\n".join(W3C))
            self.assertEqual(log.Reader(path)(W3C[1]).status, 404, "also when it starts at the end of the file")
            with gzip.open(Path(tmp, "u.gz"), "wt") as f:
                f.write("\n".join(W3C))
            self.assertEqual(__main__.scan([str(Path(tmp, "u.gz"))])[0][0].action, "block")

    def test_an_attacker_cannot_hide_a_line(self):
        for path in ("/a?id=1+UNION+SELECT+1&u=x://y/z", "/a?u=http://b.example/?id=1+UNION+SELECT+1"):
            d = {**JSON["Cloudflare"], "ClientRequestURI": path}
            self.assertIn("UNION SELECT", log.parse(json.dumps(d)).path.replace("+", " "), path)
        nested = {**JSON["Cloudflare"], "ClientRequestUserAgent": 'sqlmap/1.10 "stream" nginx: a'}
        for line in (json.dumps({"log": json.dumps(nested), "stream": "stdout"}), "2026-12-31T12:00:01Z " + json.dumps(nested),
                     "2026-12-31T12:00:01.5Z stdout F " + json.dumps(nested, separators=(",", ":"))):
            self.assertIn("sqlmap/1.10", log.parse(line).agent)
        self.assertIsNone(log.parse('{"remote_addr": "203.0.113.9", "time": "inf", "request": "GET / HTTP/1.1", "status": 200}'))

    def test_a_log_inside_a_log_inside_a_log(self):
        line = COMBINED
        for _ in range(3):
            line = json.dumps({"log": line, "stream": "stdout"})
        self.assertIsNone(log.parse(line))

    def test_only_the_real_sudo_speaks_for_the_system(self):
        def line(exe, name="sudo", way="syslog"):
            return json.dumps({"__REALTIME_TIMESTAMP": "1798700000000000", "SYSLOG_IDENTIFIER": name, "_COMM": "sudo", "_UID": "1000", "_EXE": exe,
                               "_TRANSPORT": way, "MESSAGE": "x"})
        self.assertEqual(log.parse(line("/usr/bin/sudo")).path, "sudo: x")
        self.assertEqual(log.parse(line("/tmp/sudo")).path, "user 1000 as sudo: x")
        self.assertEqual(log.parse(line("/usr/bin/sudo", "sshd")).path, "user 1000 as sshd: x")
        self.assertEqual(log.parse(line("/usr/bin/sudo", way="stdout")).path, "user 1000 as sudo: x")

    def test_programs_that_show_a_log(self):
        for path, first in (("docker:web", "docker"), ("podman:web", "podman"), ("kubernetes:shop/deployment/web", "kubectl"), ("kubernetes:shop/app=web", "kubectl"),
                            ("cloudwatch:/aws/apigateway/a", "aws")):
            self.assertEqual(watch.command(path)[1][0], first)
        for path in ("docker:--help", "kubernetes:web", "kubernetes:-x/web", "docker:a b", "docker:"):
            with self.assertRaises(ValueError, msg=path):
                watch.command(path)


class Doors(unittest.TestCase):
    def test_a_refused_door_does_not_delay_the_website(self):
        from test_atalaya import ev
        from test_server import BAD, failed
        d = Detector(rules.load())
        d.feed(ev(agent="sqlmap/1.10", source=BAD, t=1798700000))
        [d.feed(failed(4000 + i, i)) for i in range(8)]
        before = d.state[BAD].blocked_at
        d.retry_soon(BAD, login=True)
        self.assertEqual(d.state[BAD].blocked_at, before)


if __name__ == "__main__":
    unittest.main()
