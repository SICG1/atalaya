# Atalaya

**English** | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya reads your web server log, recognizes offensive tools such as ARTEX, HexStrike, sqlmap or Nuclei, and can block them with nftables. It is a small Python program with no dependencies.

Many tools no longer say their name: Nuclei, Nikto and dirsearch present themselves as a normal browser. Atalaya also looks at what they do, and every decision says why it was taken.

## Try it on a log you already have

You need Python 3.11 or newer. This only reads:

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

It reads the *combined* format, the default in nginx and Apache, also from `.gz` files.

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

**Behind a proxy or a CDN**, set the real client address in your web server first. nftables cannot block a client that reaches you through a proxy, so there use `watch` without `--block`.

## When it blocks

1. A tool says its own name, or hides an attack in it. One request is enough.
2. Within ten minutes, two different kinds of signal arrive in separate requests and one is an attack. For example: looking for `/.env` and trying an SQL injection.
3. Someone looks for secrets, for administration panels of several products and for many missing pages. That is a dictionary of hidden pages.

A single forged link or behaviour alone never blocks. Asking for many missing pages proves automation, not an attack: search engines do it too.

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

**Twelve other projects, feature by feature.** ✅ yes, 🟡 in part or with another product, — we did not find it in its documentation.

| Project | Knows ARTEX | Looks at behaviour | Reads the log you already have | Blocks on your server | Can start by observing | Blocks expire | Languages | What you need |
|---|---|---|---|---|---|---|---|---|
| **Atalaya** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **10** | **Python; nftables to block** |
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

**When another one is the better choice.** Atalaya reads a log, so it acts after the request arrived. To inspect the content of a request before it reaches your site, use OWASP CRS. To share the addresses of attackers with thousands of servers, or to protect more than a website, use CrowdSec. To also protect Wazuh, Splunk or the cloud, use ai-defence-kit. Any of them can run next to Atalaya; we have not tested them together.

## What we measured

| Test | Result |
|---|---|
| Eight real tools against a test site, one short run each | All blocked. Five on the first request, Nuclei on the 5th, dirsearch on the 17th, Nikto on the 37th |
| 10,000 real requests to a public site (2015) | 0 blocked, 1 notice |
| 237,184 real requests to another public site (2017 to 2022) | 112 blocks. We read them all and every one was probing or attacking. Repeat it with `tests/real_traffic.py` |
| nftables, IPv4 and IPv6, in an isolated network | The attacker was cut off, its neighbours were not, and unblocking worked |

**Limits of these numbers.** Half of the second site was used to adjust the rules. The other half was kept apart, and after looking at it we made the blocking criterion stricter. Both sites are small and technical, so measure on yours before blocking. We did not count the attacks that went unnoticed. The ARTEX sessions come from our own installation and are not public, because they contain addresses of the sites tested. Part of the names in our rules also comes from that installation: without those rules, Atalaya blocks 12 of the 19.

**What it cannot see.** The access log has no request bodies and almost no headers. A malicious page could make a visitor's browser send several bad requests and get that visitor blocked for an hour. An attacker with many addresses can use up the hourly limit. If you raised the 8 KB limit that nginx and Apache put on each request line or header, the middle of longer ones is not inspected. With Docker, traffic to published ports may not pass through the chain that Atalaya uses. A patient attacker who changes address and looks like a browser can pass. Atalaya is one more layer; it does not replace updates or a web application firewall.

## Help make it better

New rules, false alarms and fixes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). A new version is only published if it detects no later and raises no more false alarms than the last one. The acknowledgements are in [CREDITS.md](CREDITS.md).

Use it on servers you own or are allowed to protect. [MIT license](LICENSE).
