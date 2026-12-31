"""What happens inside a server: logins, files, programs and logs that arrive from another computer."""
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

from atalaya import files, log, panel, programs, rules, watch
from atalaya.detector import Detector
from atalaya.nginx import Nginx
from atalaya.store import Store
from test_atalaya import FakeFirewall, ev
from test_panel import engine

BAD = "203.0.113.9"


def auth(text, seconds=0, program="sshd[812]", host="web1"):
    return f"{datetime.fromtimestamp(1798700000 + seconds).astimezone().isoformat()} {host} {program}: {text}\n"


def failed(port, seconds=0, user="root", source=BAD):
    return log.parse(auth(f"Failed password for {user} from {source} port {port} ssh2", seconds))


class Logins(unittest.TestCase):
    def test_both_dates_and_every_kind_of_failure(self):
        old = datetime.fromtimestamp(time.time() - 60)
        for line in (auth("Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2"),
                     f"{old:%b} {old.day:2} {old:%H:%M:%S} web1 sshd[1]: Invalid user admin from 203.0.113.9 port 4242\n",
                     auth("Connection closed by authenticating user admin 203.0.113.9 port 4242 [preauth]", program="sshd-session[3]"),
                     auth("message repeated 3 times: [ Failed password for admin from 203.0.113.9 port 4242 ssh2]")):
            e = log.parse(line)
            self.assertEqual((e.source, e.method, e.path, e.status, e.referer.split("/")[0]), (BAD, "LOGIN", "admin", 401, "4242"), line)
        e = log.parse(f"{old:%b} {old.day:2} {old:%H:%M:%S} web1 sshd[1]: Invalid user a from 203.0.113.9 port 1\n")
        self.assertAlmostEqual(e.time, old.timestamp(), delta=1)

    def test_a_user_name_cannot_accuse_another_address(self):
        for text in ("Failed password for invalid user x from 198.51.100.7 port 22 ssh2 from 203.0.113.9 port 4242 ssh2",
                     "Invalid user x from 198.51.100.7 port 22 from 203.0.113.9 port 4242",
                     "Connection closed by invalid user x 198.51.100.7 port 22 [preauth] 203.0.113.9 port 4242 [preauth]"):
            self.assertEqual(log.parse(auth(text)).source, BAD, text)

    def test_a_key_that_is_not_accepted_is_not_a_failure(self):
        e = log.parse(auth("Failed publickey for ana from 203.0.113.9 port 4242 ssh2: RSA SHA256:abc"))
        self.assertEqual(e.method, "SYSTEM")

    def decide(self, events, **kw):
        d = Detector(rules.load(), **kw)
        return [x for x in map(d.feed, events) if x]

    def test_each_password_counts_and_each_connection_once(self):
        self.assertEqual(len(self.decide([failed(4242, i) for i in range(8)])), 1, "Hydra tries several in one connection")
        closed = "Connection closed by invalid user x 203.0.113.9 port 4242 [preauth]"
        self.assertEqual(self.decide([log.parse(auth(closed, i)) for i in range(30)]), [])
        same = [log.parse(auth(x, i)) for i in range(4) for x in (f"Invalid user x from 203.0.113.9 port {i}", closed.replace("4242", str(i)),
                                                                f"Failed password for invalid user x from 203.0.113.9 port {i} ssh2")]
        self.assertEqual(self.decide(same + same[:1]), [], "three lines about the same password")
        [d] = self.decide([failed(4000 + i, i) for i in range(10)])
        self.assertEqual((d.action, d.login, d.reasons[0]["rule"], d.reasons[0]["technique"]), ("block", "failed", "AT-0060", "T1110"))
        self.assertEqual(self.decide([failed(4000 + i, i) for i in range(10)], allow=[BAD]), [])

    def test_patience_does_not_hide(self):
        d = self.decide([failed(4000 + i, i * 1500) for i in range(21)])[0]
        self.assertEqual(d.reasons[0]["rule"], "AT-0061")

    def test_entering_after_many_failures_is_always_told(self):
        entered = log.parse(auth("Accepted password for root from 203.0.113.9 port 5555 ssh2", 40))
        found = self.decide([failed(4000 + i, i) for i in range(12)] + [entered])
        self.assertEqual([d.login for d in found], ["failed", "entered"])
        self.assertIn("AT-0062", [r["rule"] for r in found[1].reasons])
        self.assertEqual(self.decide([failed(4000 + i, i) for i in range(3)] + [entered]), [], "somebody who mistyped")

    def test_an_attacker_from_before_a_restart_loses_the_same_door(self):
        d = Detector(rules.load())
        for e in [failed(4000 + i, i) for i in range(12)] + [log.parse(auth("Accepted password for root from 203.0.113.9 port 5 ssh2", 40))]:
            d.feed(e)
        d.decide_again()
        self.assertEqual(d.feed(failed(6000, 60)).login, "failed")

    def test_the_door_of_the_server_is_closed_too_and_the_team_knows(self):
        calls, told = [], []

        class Wall(FakeFirewall):
            def block(self, source, seconds, login=False):
                calls.append((source, login))

        d = Detector(rules.load())
        guard = watch.Guard(d, True, io.StringIO(), fw=Wall(), notify=told.append)
        for e in [failed(4000 + i, i) for i in range(12)] + [log.parse(auth("Accepted password for root from 203.0.113.9 port 5 ssh2", 40))]:
            if decision := d.feed(e):
                guard.handle(decision)
        self.assertEqual((calls, len(told)), ([(BAD, True)] * 2, 2))


    def test_a_line_of_the_website_inside_a_user_name_hides_nothing(self):
        e = log.parse(auth('Failed password for invalid user - - [31/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 from 203.0.113.9 port 4 ssh2'))
        self.assertEqual((e.source, e.method), (BAD, "LOGIN"))

    def test_a_block_of_the_website_does_not_silence_the_other_door(self):
        d = Detector(rules.load())
        self.assertEqual(d.feed(ev(agent="sqlmap/1.10", source=BAD, t=1798700000)).login, "")
        self.assertEqual([x.login for x in map(d.feed, [failed(4000 + i, i) for i in range(8)]) if x], ["failed"])

    def journal(self, uid, text, program="sshd"):
        return log.parse(json.dumps({"__REALTIME_TIMESTAMP": "1798700000000000", "_HOSTNAME": "web1", "SYSLOG_IDENTIFIER": program,
                                     "_UID": uid, "_COMM": program, "MESSAGE": text}))

    def test_in_the_journal_nobody_can_pretend_to_be_the_system(self):
        text = "Failed password for root from 203.0.113.9 port 4 ssh2"
        self.assertEqual(self.journal("0", text).method, "LOGIN")
        self.assertEqual(self.journal("0", list(text.encode())).method, "LOGIN")
        fake = self.journal("1000", text)
        self.assertEqual((fake.method, fake.path[:20]), ("SYSTEM", "user 1000 as sshd: F"))
        self.assertIsNone(Detector(rules.load()).feed(self.journal("1000", "add 'eve' to group 'sudo'", "usermod")))

    def test_nginx_does_not_claim_what_it_cannot_do(self):
        with self.assertRaisesRegex(RuntimeError, "nftables"):
            Nginx("nowhere").block(BAD, 60, login=True)


class Inside(unittest.TestCase):
    def test_what_the_system_says(self):
        e = engine()
        for text, program in (("new user: name=eve, UID=1005, GID=1005, home=/home/eve", "useradd[9]"),
                              ("add 'eve' to group 'sudo'", "usermod[10]"), ("session opened for user root", "CRON[11]")):
            e.feed(log.parse(auth(text, program=program)))
        [a] = e.store.alerts()
        full = e.store.alert(a["id"])
        self.assertEqual((a["source"], a["attack"], [r["rule"] for r in a["rules"]], a["requests"]), ("@web1", 1, ["AT-0063", "AT-0064"], 2))
        self.assertEqual(full["lines"][0]["path"], "useradd: new user: name=eve, UID=1005, GID=1005, home=/home/eve")
        self.assertIsNone(e.block(a["id"], "Ana"), "there is no address to block")
        self.assertEqual(e.minutes, {}, "it is not traffic of the website")

    def test_an_alarm_is_told(self):
        e, told = engine(), []
        e.guard.notify = told.append
        e.feed(log.parse(auth("add 'eve' to group 'sudo'", program="usermod[10]")))
        self.assertEqual(told, ["Atalaya: web1 - An account can now administer the server"])


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name, "www")
        (self.root / "uploads").mkdir(parents=True)
        (self.root / "index.html").write_text("hello")

    def engine(self, **kw):
        e = engine()
        return panel.Engine(e.store, e.detector, e.guard, [], watched=[str(self.root)], **kw)

    def test_the_first_look_learns_and_the_next_ones_tell(self):
        e = self.engine()
        e.look()
        self.assertEqual((e.store.alerts(), e.folders[str(self.root)]["files"]), ([], 1))
        (self.root / "index.html").write_text("owned")
        (self.root / "uploads" / "a.PHP").write_text("<?php")
        e.look()
        [a] = e.store.alerts()
        self.assertEqual({r["rule"] for r in a["rules"]}, {"AT-0070"} | ({"AT-0071"} if os.sep == "/" else set()))
        self.assertEqual(sorted(x["path"].split()[0] for x in e.store.alert(a["id"])["lines"]), ["added", "changed"])
        again = panel.Engine(e.store, e.detector, e.guard, [], watched=[str(self.root)])
        (self.root / "index.html").unlink()
        again.look()                        # after a restart it remembers what was there
        self.assertIn("deleted", e.store.alert(a["id"])["lines"][-1]["path"])

    def test_putting_the_old_date_back_does_not_hide_a_change(self):
        file = self.root / "index.html"
        was = file.stat()
        _, before = files.look(self.root, {})
        time.sleep(0.02)
        file.write_text("HELLO")
        os.utime(file, ns=(was.st_atime_ns, was.st_mtime_ns))
        if os.name == "nt":
            self.skipTest("Windows keeps the date of creation in that field")
        self.assertEqual([c[0] for c in files.look(self.root, before)[0]], ["changed"])

    def test_a_strange_name_is_seen(self):
        self.assertEqual(files._name("/w/uploads/a\n.php"), "/w/uploads/a\\n.php")
        self.assertEqual(files._name("/w/uploads/\udcff.php"), "/w/uploads/\\udcff.php")
        rule = next(r for r in rules.load() if r.id == "AT-0071")
        self.assertTrue(rule.pattern.search("added " + files._name("/w/uploads/a\n.php")))

    def test_a_missing_folder_is_not_a_thousand_deleted_files(self):
        e = self.engine()
        e.look()
        self.root.rename(self.root.with_name("gone"))
        e.look()
        self.assertEqual(e.store.alerts(), [])
        self.assertIn("no such folder", e.folders[str(self.root)]["error"])

    def test_a_place_that_cannot_be_read_does_not_stop_the_rest(self):
        (self.root / "secret").mkdir()
        (self.root / "secret" / "a").write_text("x")
        before = files.look(self.root, {})[1]
        scandir = os.scandir

        def refuse(folder):
            if str(folder).endswith("secret"):
                raise OSError(36, "File name too long")
            return scandir(folder)
        os.scandir = refuse
        self.addCleanup(setattr, os, "scandir", scandir)
        (self.root / "new.html").write_text("x")
        changes, now = files.look(self.root, before)
        self.assertEqual(sorted(c[0] for c in changes), ["added", "unreadable"])
        self.assertEqual(files.look(self.root, now)[0], [], "it is told once")
        os.scandir = scandir
        self.assertEqual(files.look(self.root, now)[0], [])

    @unittest.skipIf(os.name == "nt", "a path this long cannot be made there")
    def test_a_path_too_long_on_purpose(self):
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(self.root / "uploads")
        for _ in range(25):
            os.mkdir("d" * 200)
            os.chdir("d" * 200)
        Path("x.php").write_text("<?php")
        os.chdir(here)
        (self.root / "z.html").write_text("x")
        changes, _ = files.look(self.root, {})
        self.assertIn("unreadable", [c[0] for c in changes])
        self.assertIn(str(self.root / "z.html"), [c[1] for c in changes])
        import shutil
        shutil.rmtree(self.root / "uploads")

    def test_ignored(self):
        (self.root / "a.log").write_text("x")
        (self.root / "b.log").mkdir()
        (self.root / "b.log" / "x.php").write_text("<?php")
        names = lambda *ignore: sorted(Path(p).name for p in files.look(self.root, {}, ignore)[1])
        self.assertEqual(names("*.log"), ["index.html", "x.php"], "a folder cannot hide behind a pattern for files")
        self.assertEqual(names("*.log", "b.log/"), ["index.html"])


class Programs(unittest.TestCase):
    PACKAGES = "ii \topenssl\t3.0.1\tlibssl3\nii \topenssl\t3.0.1\topenssl\nii \tbash\t5.2\tbash\nrc \told\t1\told\n"

    def run_(self, *command):
        return self.PACKAGES if command[0] == "dpkg-query" else "Listing...\nlibssl3/noble-security 3.0.2 amd64 [upgradable from: 3.0.1]\n"

    def get(self, url, body=None):
        if body is None:
            return {"vulnerabilities": [{"cveID": "CVE-2026-1"}]}
        out = []
        for q in body["queries"]:
            if q["package"]["name"] != "openssl":
                out.append({})
            elif "page_token" in q:
                out.append({"vulns": [{"id": "UBUNTU-CVE-2026-1"}]})
            else:
                out.append({"vulns": [{"id": "UBUNTU-CVE-2026-2"}, {"id": "USN-1-1"}], "next_page_token": "x"})
        return {"results": out}

    def test_flaws_of_every_page_and_what_to_do(self):
        self.assertEqual(programs.check(self.get, self.run_, "Ubuntu:24.04:LTS"),
                         [{"name": "openssl", "version": "3.0.1", "flaws": ["CVE-2026-1", "CVE-2026-2", "USN-1-1"],
                           "exploited": ["CVE-2026-1"], "update": True}])

    def test_names_of_systems(self):
        self.assertEqual([programs.system(f'ID={i}\nVERSION_ID="{v}"\n') for i, v in
                          (("ubuntu", "24.04"), ("ubuntu", "25.10"), ("debian", "12"), ("fedora", "43"))],
                         ["Ubuntu:24.04:LTS", "Ubuntu:25.10", "Debian:12", None])

    def test_an_exploited_flaw_is_told_once(self):
        e = engine()
        e.programs["on"], check = True, programs.check
        programs.check = lambda: check(self.get, self.run_, "Ubuntu:24.04:LTS")
        self.addCleanup(setattr, programs, "check", check)
        e.ask()
        e.ask()
        [a] = e.store.alerts()
        self.assertEqual((a["rules"][0]["rule"], a["attack"], a["requests"]), ("AT-0080", 1, 1))


class Distant(unittest.TestCase):
    def test_what_is_run(self):
        host, argv = watch.command("ssh://ana@web1/var/log/a b;id.log")
        self.assertEqual((host, argv[-2:]), ("web1", ["ana@web1", "tail -n 20000 -F -- '/var/log/a b;id.log'"]))
        self.assertIn("journalctl", watch.command("ssh://web1/journal:")[1][-1])
        self.assertEqual(watch.command("journal:")[0], "")
        for path in ("/var/log/a.log", "ssh://-oProxyCommand=id/var/log/a", "ssh://a@-oX/var/log/a", "ssh://web1 -x/a"):
            self.assertIsNone(watch.command(path), path)

    def test_a_command_that_ends_is_started_again(self):
        said, starts = [], []
        code = "import sys; print('one'); print('no route', file=sys.stderr); sys.exit(255)"
        lines = watch.stream(lambda: [sys.executable, "-c", code], stop=lambda: len(starts) > 2,
                             begin=lambda: starts.append(1), trouble=said.append, wait=0.05)
        self.assertEqual([x.strip() for x in lines][:2], ["one", "one"])
        self.assertIn("no route", said[0])

    def test_another_server_is_told_about_but_never_blocked_here(self):
        e, told, now = engine(block=True), [], time.time()
        e.guard.notify = told.append
        when = datetime.fromtimestamp(now).astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
        text = f'203.0.113.9 - - [{when}] "GET /?id=1 HTTP/1.1" 200 5 "-" "sqlmap/1.10"\n'
        path = "ssh://web1/var/log/nginx/access.log"
        e.logs[path] = {"path": path, "read": 0, "unread": 0, "last": None, "error": "", "ready": False}
        stream = watch.stream
        watch.stream = lambda start, idle, begin, trouble: (begin(), iter([text] * 2))[1]
        self.addCleanup(setattr, watch, "stream", stream)
        e.follow(path, watch.command(path))
        e.follow(path, watch.command(path))       # a cut: the same lines arrive again
        [a] = e.store.alerts()
        self.assertEqual((a["requests"], e.guard.fw.calls, len(told)), (2, [], 1))
        self.assertEqual(e.store.alert(a["id"])["lines"][0]["host"], "web1")

    def test_what_another_server_says_decides_nothing_here(self):
        e, now = engine(block=True), time.time()
        for i in range(12):
            e.feed(failed(4000 + i)._replace(time=now + i, host="web1"), act=False)
        self.assertEqual((e.guard.fw.calls, e.detector.state), ([], {}))
        for i in range(8):
            e.feed(failed(5000 + i)._replace(time=now + 20 + i))
        self.assertEqual(len(e.guard.fw.calls), 1, "its own failures do count")

    def test_a_database_of_the_last_version_still_opens(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp, "a.db"))
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE request(alert INTEGER NOT NULL, time REAL, method TEXT, path TEXT, status INTEGER, agent TEXT)")
            db.commit()
            db.close()
            store = Store(path)
            e = engine(store)
            e.feed(log.parse(auth("add 'eve' to group 'sudo'", program="usermod[10]")))
            self.assertEqual(len(store.alerts()), 1)
            store.db.close()


if __name__ == "__main__":
    unittest.main()
