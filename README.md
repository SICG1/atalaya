<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="version 0.8.2" src="https://img.shields.io/badge/version-0.8.2-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="dependencies none" src="https://img.shields.io/badge/dependencies-none-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="languages 10" src="https://img.shields.io/badge/languages-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="rules 54" src="https://img.shields.io/badge/rules-54-ff7a5c"></a>
<a href="LICENSE"><img alt="license MIT" src="https://img.shields.io/badge/license-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="bug bounty hall of fame" src="https://img.shields.io/badge/bug%20bounty-hall%20of%20fame-b7770d"></a>
</p>

**English** | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya reads your web server log, recognizes offensive tools such as ARTEX, HexStrike, sqlmap or Nuclei, and can block them with nftables. It also watches the server itself: who enters, which files change and which programs have known flaws. It is a small Python program with no dependencies.

Many tools no longer say their name: Nuclei, Nikto and dirsearch present themselves as a normal browser. Atalaya also looks at what they do, and every decision says why it was taken.

![What Atalaya reads, how it decides and what it does](docs/img/flow.en.svg)

## Why Atalaya

- **It tells tools apart from people.** It noticed 26 of 30 offensive tools, and in the traffic of 1,753 ordinary addresses it raised one notice.
- **It is fast.** 26 milliseconds from the attack to the block, measured with a real nginx.
- **It explains itself.** Every decision shows the rule, the evidence and its number in MITRE ATT&CK.
- **It starts in one minute.** One command, nothing to configure, no dependencies, and it only observes until you say otherwise.
- **Your data stay with you.** No account, no cloud and no telemetry. On its own it only asks your DNS about search engines; [the rest you turn on](#what-we-measured).

## Works with

It reads 19 kinds of log, tells 40 places and blocks in 16, several at once. Each connector is one short file, so adding another needs no code.

| | |
|---|---|
| **Reads** | nginx, Apache, Caddy, Traefik, HAProxy, IIS, Nginx Proxy Manager, Cloudflare, AWS, Google Cloud, Azure, Akamai, Vercel, Istio, Kong, Suricata, Zeek |
| **From** | Files, other servers over SSH, Docker, Podman, Kubernetes, CloudWatch, the journal of Linux |
| **Tells chats and phones** | Slack, Discord, Microsoft Teams, Google Chat, Telegram, Mattermost, Rocket.Chat, Matrix, Zulip, LINE, ntfy, Gotify, Pushover, e-mail |
| **Tells who is on call** | PagerDuty, Opsgenie, Alertmanager, Squadcast, SIGNL4 |
| **Tells your SIEM** | Splunk, Elasticsearch, OpenSearch, Loki, Graylog, Datadog, New Relic, Sumo Logic, Better Stack, Axiom, OpenTelemetry, and by syslog QRadar, ArcSight, Microsoft Sentinel, FortiSIEM and Wazuh |
| **Opens cases** | TheHive, DFIR-IRIS, MISP, Jira, GitHub, GitLab, Linear |
| **Blocks in** | nftables, nginx, Apache, HAProxy, Caddy, ipset, ufw, firewalld, Fail2ban, CrowdSec, pf, Windows Firewall, Cloudflare, AWS WAF, OPNsense, and a list that FortiGate, Palo Alto Networks, Check Point and pfSense can read |
| **Answers** | Any assistant with MCP |

Not all of them were tested with the real service. [docs/connectors.md](docs/connectors.md) says which ones were, and how to write each one.

## Try it on a log you already have

You need Python 3.11 or newer. This only reads:

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

It reads the *combined* format, the default in nginx and Apache, and the JSON logs of Caddy, Traefik and nginx. It also opens `.gz` files.

## Choose your language

Atalaya speaks ten languages: German, English, Spanish, French, Italian, Japanese, Korean, Portuguese, Russian and Chinese. It takes the language of your system. To choose another one, use `--lang` or the variable `ATALAYA_LANG`:

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

Rule numbers and actions are the same in every language. To add or correct a language, edit one file: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Watch a live log

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

Watching only observes. Each notice is one line of JSON. Leave it like this for some days and review what it would have blocked.

## Open the panel

![The panel: the traffic of the day with each attack on it, the alerts to review, and one of them open](docs/panel.png)

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

The first command shows an address with an access key. Open it in the browser. The panel only listens on the computer where it runs, so the second command lets you open the panel of a server from your own.

One view for each person on the team:

- **Analyst:** the alerts to review, what each address asked for, and buttons to take, close, note or block. Everything works from the keyboard.
- **Investigator:** search by address, page, program, tool or rule, and export to a spreadsheet.
- **Team lead:** how many attacks, how long the team takes, and how many were false alarms.
- **Administrator:** the logs it reads, who is blocked, and how each rule behaves.

It starts by only observing. Add `--allow` and `--block` to block, as explained below. Alerts are kept in `atalaya.db` for 90 days. The name of each person is not verified: whoever has the key can write any name.

## Block

Write your own addresses in a file, one per line: your office, your monitoring and any authorized tester. Then, on Linux and as root:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

- It uses its own nftables table and touches nothing else.
- A block lasts one hour and grows with each repetition, up to one day.
- It stops at 20 blocks per hour, counted since it started, so a mistake cannot lock out the whole site.
- Port 22 always stays open. If you administer the server through another port, put your address in the allow file.
- An address you release by hand has ten minutes of grace before it can be blocked again.
- Private addresses are never blocked: they are usually a proxy or a balancer. Put the public addresses of your proxy or CDN in the allow file.

**Behind a proxy or a CDN**, set the real client address in your web server first. nftables cannot block a client that reaches you through a proxy, so there use `--nginx`, explained below.

## Reports, notices and blocking inside nginx

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

- `--html` writes one page that opens in any browser. It loads nothing from outside.
- `--known` reads a list of attackers, one address or network per line. An address on the list is blocked at its first attack. Being on the list is not enough.
- `--notify` sends each block to a chat, a SIEM or a case system, and can be repeated. Without `--block` it tells you what it would have blocked. Run `atalaya connectors` to see them all.
- `--wall` blocks somewhere else: Apache, Cloudflare, ufw and others. It can be repeated too.
- `--nginx FILE` is the same as `--wall nginx=FILE`: it writes the blocks to a file and reloads nginx. It works behind a proxy if nginx knows the real address (`real_ip`). If nginx refuses the file, Atalaya takes it back. nginx does not check blocks in a `location` that only uses `return`.
- To keep it running, use the example in [docs/atalaya.service](docs/atalaya.service).

## Watch the server too

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Who enters.** Give it `/var/log/auth.log`, or `journal:` where there is no such file. It blocks who fails 8 passwords in ten minutes or 20 in a day, also on port 22. It always tells you when somebody enters after many failures. Put your own address in the allow file first.
- **Accounts.** It tells you about new accounts, new administrators and failed administrator passwords.
- **Files.** `--files` looks at a folder every minute and tells you what was added, changed or deleted. It raises the alarm when a program appears where visitors upload files. Leave files out with `--ignore '*.log'`.
- **Programs.** `--programs` asks once a day which installed programs have known flaws, which have an update ready and which ones attackers are using. It works on Debian and Ubuntu. It sends the names and versions of your programs to osv.dev.
- **Other servers.** `ssh://server/path` reads a log over SSH, with your own keys. Nothing is installed there. It only watches: to block, run Atalaya on that server.
- Each signal carries its number in MITRE ATT&CK.

Limits: a file that appears and disappears within a minute is not seen, and whoever is already root can deceive any program on that server. Run it as root to read those logs.

## Watch the whole network

```text
python3 -m atalaya watch network:
```

Atalaya reads what [Suricata](https://suricata.io) sees in every packet, and decides with it. That way it also notices computers of yours that behave as if they had malware, computers that attack others, and attacks by any protocol or in the body of a request. It can block for all that is behind the computer where it runs. [How to install it, and how to stop an attack before it arrives](docs/network.md).

## Ask your assistant

Any assistant with MCP reads the alerts and answers questions such as: did anybody enter the server last night? Add one of the last two commands to it, as an MCP server:

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

The second command uses the panel of this computer, and the third the one of a server over SSH. The assistant can only read: it does not block, close alerts or change the database. Two things to know:

- The pages and names it reads were written by attackers. Atalaya warns the assistant, but check before you act.
- What it reads is sent to the company that offers the assistant.

## When it blocks

1. A tool says its own name, hides an attack in it, or pretends to be a browser that does not exist. One request is enough.
2. Within ten minutes, two different kinds of signal arrive in separate requests and one is an attack. For example: looking for `/.env` and trying an SQL injection.
3. Someone looks for secrets, for administration panels of several products and for many missing pages. That is a dictionary of hidden pages.
4. Someone asks for 20 different missing pages in one minute, without coming from any link. Images, numbered pages, search engines and browsers do not count.
5. Someone fails 30 times in one minute on a login page. This works if your site answers 401 or 403. Browsers do not count here either.
6. A program that is not a browser repeats 20 different attacks in one minute.
7. A program that is not a browser tries published flaws of three different products in ten minutes, and your site has none of them.

Rules 4 to 7 leave out whoever says it is a browser, because a page on another site can make a visitor's browser send those requests. An attacker who pretends to be a browser is only blocked by the first three.

A single forged link never blocks. Slow visits to missing pages do not block either: search engines make them too.

**38,400 published flaws.** Atalaya knows the page of each one, taken from its official description in the National Vulnerability Database (CVE). When somebody tries one, the alert gives its number, and says if attackers are using it now according to CISA. It includes 5,700 WordPress plugins. Two limits:

- It counts as a sign when your site does not have that page, or when the request also carries an attack. If you do have that program, normal visits raise nothing.
- Several flaws can share a page. The number says which flaws that page has, not which one the attacker had in mind.

To bring the newest ones: `python tools/flaws.py DIRECTORY`.

**Fortinet devices.** Attackers try their published flaws against any site. Atalaya recognizes the web addresses of ten of them, from CVE-2018-13379 to CVE-2026-142383, as one sign of attack. This does not patch a Fortinet device: install the vendor's updates.

ARTEX can label authorized tests as `ARTEX-Assessment/1.0`. Atalaya only reports that label, because anyone can copy it.

## How it compares

**The same logs, four programs, each with the rules it ships.** Measured on 31 December 2026.

| | Offensive tools blocked | ARTEX sessions blocked | Addresses blocked in ordinary traffic |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Atalaya was the only one that blocked nobody in the ordinary traffic. Of the five addresses that CrowdSec blocked, four were crawlers and one was looking for administration pages. The bot blocker refuses many crawlers on purpose. How we measured, and what the numbers do not say: [docs/comparison.md](docs/comparison.md).

**Next to Wazuh.** Wazuh 4.14.12, a new installation with the rules it ships, reading the same logs on the same computer.

| | Atalaya | Wazuh 4.14.12 |
|---|---|---|
| Offensive tools noticed, of 30 | **26** | 22 |
| ARTEX sessions noticed, of 19 | **19** | 16 |
| Ordinary traffic, 1,753 addresses | **1 notice** | 165 alerts about 61 addresses |
| From the attack to the notice, middle case | **18 ms** | 1,628 ms; 647 ms after adjusting it |
| From the attack to the response, middle case | **12 ms** | 1,084 ms; 101 ms after adjusting it |

Wazuh covers far more: Windows and macOS, dozens of kinds of logs, configuration checks and compliance reports. Atalaya does not replace it. We chose part of our rules looking at some of these logs, so the first two rows favour us. [How we measured](docs/comparison.md#next-to-wazuh).

**Next to Suricata.** Suricata 8.0.9 with its 53,338 open rules, receiving the same requests as network traffic.

| | Atalaya | Suricata 8.0.9 |
|---|---|---|
| Offensive tools noticed, of 30 | **26** | 23 |
| Ordinary traffic, 1,753 addresses | **1 notice** | 166 alerts about 39 addresses |
| Memory | **36 MB** | 604 MB |
| Attacks inside HTTPS | **yes**, it reads the log | only if something else decrypts them |
| Protocols | web and SSH | **dozens** |

Suricata watches the whole network and dozens of protocols. They go well together: [with its eyes](docs/network.md), Atalaya watches the whole network too. [The detailed table](docs/comparison.md#next-to-suricata).

<details>
<summary><b>Twelve other projects, feature by feature</b></summary>

✅ yes, 🟡 in part or with another product, — we did not find it in its documentation.

| Project | Knows ARTEX | Looks at behaviour | Reads the log you already have | Blocks on your server | Can start by observing | Blocks expire | Languages | What you need |
|---|---|---|---|---|---|---|---|---|
| **Atalaya** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **10** | **Python; nftables or nginx to block** |
| [ai-defence-kit](https://github.com/giorgipirveli/ai-defence-kit) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1 | nginx and Fail2ban |
| [Hlín](https://github.com/kelkalot/hlin) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1 | nginx; Zeek for its sensor |
| [AgentMirage](https://github.com/L4zyK0ala/AgentMirage) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 2 | Its sensor in front of the site |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ | 1 | A service and a blocking component |
| [Stop Artex Against](https://github.com/JoasASantos/Stop-Artex-Against) | ✅ | ✅ | ✅ | 🟡 | ✅ | ✅ | 1 | Changes in the web server |
| [artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) | ✅ | ✅ | ✅ | 🟡 | ✅ | ✅ | 1 | A SIEM, a WAF or a cloud firewall |
| [artex-defense-playbook](https://github.com/mytrashcan/artex-defense-playbook) | ✅ | ✅ | ✅ | ✅ | — | 🟡 | 1 | Code inside your application |
| [AgentCapture](https://github.com/Tcotl/AgentCapture) | ✅ | ✅ | — | 🟡 | — | ✅ | 2 | A decoy platform |
| [aipt-detections](https://github.com/theori-io/aipt-detections) | ✅ | ✅ | — | 🟡 | ✅ | — | 2 | ModSecurity, Suricata or a SIEM |
| [Fail2ban](https://github.com/fail2ban/fail2ban) | — | 🟡 | ✅ | ✅ | — | ✅ | 1 | A service |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) | — | 🟡 | — | ✅ | 🟡 | — | 1 | A web application firewall |
| [nginx Ultimate Bad Bot Blocker](https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker) | — | — | — | ✅ | — | — | 1 | nginx |

</details>

<details>
<summary><b>Paid products, by what they publish</b></summary>

We have no licences for them, so this table compares documentation, not results. Read on 31 December 2026.

| Product | Where it works | Reads the content of requests | Deals with bots | Uses attacks seen elsewhere | Alerts or reports | Can run on your servers | Published price |
|---|---|---|---|---|---|---|---|
| **Atalaya** | Your server, reading its log | — | 🟡 | 🟡 lists you give it | ✅ | ✅ | **Free, open source** |
| [Cloudflare](https://www.cloudflare.com/plans/) | Its own cloud, in front of the site | ✅ | ✅ | ✅ | ✅ | — | Free plan; Pro $20 a month, billed yearly |
| [AWS WAF](https://aws.amazon.com/waf/pricing/) | Its own cloud, in front of the site | ✅ | ✅ | ✅ | ✅ | — | $5 a month, $1 per rule and $0.60 per million requests; changes on 1 February 2027 |
| [Azure WAF](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/ag-overview) | Its own cloud, in front of the site | ✅ | ✅ | ✅ | ✅ | — | By the hour, varies by region |
| [Google Cloud Armor](https://cloud.google.com/armor/pricing) | Its own cloud, in front of the site | ✅ | ✅ | ✅ | ✅ | — | From $0.60 per million requests, plus policies and rules |
| [Akamai App & API Protector](https://www.akamai.com/products/app-and-api-protector) | Its cloud or your servers | ✅ | ✅ | ✅ | ✅ | ✅ | Not published |
| [Fastly Next-Gen WAF](https://docs.fastly.com/products/fastly-next-gen-waf) | Its cloud or your servers | ✅ | ✅ | ✅ | ✅ | ✅ | Not published |
| [Imperva WAF](https://www.imperva.com/products/web-application-firewall-waf/) | Its cloud or your servers | ✅ | ✅ | ✅ | ✅ | ✅ | Not published |
| [Fortinet FortiWeb](https://www.fortinet.com/products/web-application-firewall/fortiweb) | Appliance, virtual machine or cloud | ✅ | ✅ | ✅ | ✅ | ✅ | Not published |
| [Check Point WAF](https://www.checkpoint.com/cloudguard/appsec/) | Its cloud or your servers | ✅ | ✅ | ✅ | ✅ | ✅ | Not published |
| [DataDome](https://datadome.co/products/bot-protection/) | Its cloud or your servers | 🟡 | ✅ | — | ✅ | 🟡 | From $3,830 a month |
| [CrowdStrike Falcon](https://www.crowdstrike.com/en-us/pricing/) | An agent on each computer | — | — | ✅ | ✅ | 🟡 | From $7.99 per device and month |
| [CrowdSec](https://www.crowdsec.net/pricing) | Your server, with an optional console | ✅ | ✅ | ✅ | ✅ | ✅ | Engine free; paid lists from $1,900 a month |

These products do things that Atalaya does not: they stop a request before it arrives, check its content, or absorb a flood of traffic. Atalaya costs nothing, keeps your traffic on your server and explains each decision. CrowdStrike Falcon protects computers, not websites, so it is a complement and not an alternative.

</details>

**When another one is the better choice.** Atalaya reads a log, so it acts after the request arrived. To inspect the content of a request before it reaches your site, use OWASP CRS. To share the addresses of attackers with thousands of servers, or to protect more than a website, use CrowdSec. To also protect Wazuh, Splunk or the cloud, use ai-defence-kit. Any of them can run next to Atalaya; we have not tested them together.

## What we measured

| Test | Result |
|---|---|
| Eight real tools against a test site, one short run each | All blocked. Six on the first request, dirsearch on the 17th, Nikto on the 37th |
| 10,000 real requests to a public site (2015) | 0 blocked, 1 notice |
| 237,184 real requests to another public site (2017 to 2022) | 179 blocks. We read them all and every one was probing or attacking. Repeat it with `tests/real_traffic.py` |
| nginx 1.24 behind a proxy, with `--nginx` | Four attackers got 403, the visitor kept getting the page, and unblocking worked |
| 30 offensive tools against a local server, one run each with small lists | 22 blocked, 4 noticed (Arjun, Dalfox, dirsearch and a Metasploit scanner) and 4 not told apart from a visitor, because they only made one to three ordinary requests (EyeWitness, GoSpider, hakrawler and katana) |
| From the attack to the block, with nginx | 26 milliseconds in the middle case, 34 in the worst of twenty |
| Hydra with 60 passwords against a real SSH server, the right one in place 45 | Blocked after 8, nobody entered and a neighbour could still connect. Only watching, a shorter list got in and Atalaya said so |
| Files, on a real server: 1,605 in `/etc` | 0.2 seconds the first time, 0.01 the next ones |
| nftables, IPv4 and IPv6, in an isolated network | The attacker was cut off, its neighbours were not, and unblocking worked |

**Limits of these numbers.** Half of the second site was used to adjust the rules. The other half was kept apart, and after looking at it we made the blocking criterion stricter. The rule about 20 missing pages was chosen looking at both halves. Both sites are small and technical, so measure on yours before blocking. We did not count the attacks that went unnoticed. The ARTEX sessions come from our own installation and are not public, because they contain addresses of the sites tested. Part of the names in our rules also comes from that installation: without those rules, Atalaya blocks 12 of the 19.

**What it asks outside.** When a program says it is Google, Bing, Apple, Yandex or Baidu, `watch` and `panel` ask your DNS whether that address belongs to them. Nothing else leaves your server unless you turn on `--notify` or `--programs`, or connect an assistant.

**What it cannot see.** The access log has no request bodies and almost no headers. A malicious page could make a visitor's browser send several bad requests and get that visitor blocked for an hour. An attacker with many addresses can use up the hourly limit. If you raised the 8 KB limit that nginx and Apache put on each request line or header, the middle of longer ones is not inspected. With Docker, traffic to published ports may not pass through the chain that Atalaya uses. A patient attacker who changes address and looks like a browser can pass. Atalaya is one more layer; it does not replace updates or a web application firewall.

## Found a flaw in Atalaya?

Report it in private and enter the [hall of fame](HALL_OF_FAME.md). What counts, the rules and what you receive are in [SECURITY.md](SECURITY.md).

## Versions

The current version is **0.8.2**. The changes of each one are in [CHANGELOG.md](CHANGELOG.md). A new version is only published if it detects no later and raises no more false alarms than the last one.

## How it is made

| Part | Language |
|---|---|
| Engine, 3,000 lines | Python, standard library only |
| Panel | JavaScript, HTML and CSS, without frameworks |
| 54 rules and 10 languages | TOML, one file each |
| 38,400 published flaws | One table, [flaws.tsv](atalaya/flaws.tsv) |
| Alerts | SQLite |

## Cite it and sources

To cite Atalaya, use the **Cite this repository** button or [CITATION.cff](CITATION.cff). It relies on these public sources:

- [MITRE ATT&CK](https://attack.mitre.org/), the numbers of the techniques.
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the flaws that attackers use.
- [OSV](https://osv.dev/), the known flaws of each program.
- [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28), the connection with assistants.

## Help make it better

New rules, false alarms and fixes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). The acknowledgements are in [CREDITS.md](CREDITS.md).

Use it on servers you own or are allowed to protect. [MIT license](LICENSE).
