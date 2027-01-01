# How we compared

Measured on 31 December 2026. If a line about your project is wrong or out of date, open an issue and we will correct it.

## The four programs

| Program | Version | What was switched on |
|---|---|---|
| Atalaya | 0.4.0 | Its 29 rules, as they come, without a list of known attackers |
| CrowdSec | 1.8.3 | The collections `crowdsecurity/nginx`, `base-http-scenarios` and `http-cve`, replaying each log. Only scenarios that ask for a block count. Its shared list of attackers cannot be replayed, so it is not included |
| Fail2ban | 1.1.1 | The four stock filters that can read an access log: `apache-badbots`, `nginx-botsearch`, `nginx-bad-request` and `php-url-fopen`, with their own limits |
| nginx Ultimate Bad Bot Blocker | 31 December 2026 | Its 699 program names |

Every log given to CrowdSec ended with a test request that it had to notice. That proves it read the whole file.

## The three groups of logs

**Eight offensive tools.** One short run of dirsearch, feroxbuster, ffuf, gobuster, Nikto, Nuclei, sqlmap and WhatWeb against a test site. The logs are in `tests/data/tools`.

| Tool | Atalaya | CrowdSec | Bot blocker | Fail2ban |
|---|---|---|---|---|
| dirsearch | yes | yes | no | no |
| feroxbuster | yes | yes | no | no |
| ffuf | yes | yes | yes | no |
| gobuster | yes | yes | no | no |
| Nikto | yes | yes | no | yes |
| Nuclei | yes | yes | no | yes |
| sqlmap | yes | yes | yes | no |
| WhatWeb | yes | no | yes | no |

WhatWeb made a single request, and CrowdSec asks for two.

**ARTEX.** 37,533 requests that our own ARTEX installation recorded, to 76 sites. We cut them where it paused for more than 30 minutes. In 19 of those sessions Atalaya's rules saw at least one sign of an attack, and those 19 are the ones compared.

**Ordinary traffic.** 10,000 requests to a public site in 2015, the Elastic example named in [CREDITS.md](../CREDITS.md).

## What these numbers do not say

- **We chose the 19 ARTEX sessions with our own rules.** The other 88 showed no sign to Atalaya. Many are visits to documentation, but some may be attacks that it missed. We did not run the other programs on them.
- **Some of our ARTEX names come from this same installation.** Without the rules AT-0001 to AT-0004, Atalaya blocks 12 of the 19, fewer than CrowdSec.
- **CrowdSec was sooner in the long sessions where ARTEX hid its name.** In one of them Atalaya needed 1,244 requests. CrowdSec reacts to many missing pages in a few seconds. Atalaya waits for 20 in one minute, and leaves out search engines and whoever says it is a browser.
- **The ARTEX logs are not public**, because they contain addresses of the sites that were tested. You cannot repeat that part.
- The ordinary traffic is small and old. Measure on your own site before you block.
- Of the five addresses that CrowdSec blocked in the ordinary traffic, four were crawlers and one was looking for administration pages. The bot blocker refuses many crawlers on purpose, so its 66 are not all mistakes. Fail2ban blocked two old programs.

## Next to Wazuh

We installed the manager of Wazuh 4.14.12 from its official image in an isolated Linux, with the rules it ships. We did not test version 5.0.0, published on 15 December 2026.

- **Both read the same 55,408 lines**: 30 offensive tools, the 19 ARTEX sessions and the ordinary traffic. In a first try we wrote them too fast and Wazuh discarded 35,809, because its queue holds 1,024 lines. We repeated it with a longer queue and it discarded none. Those are the numbers we give.
- **"Noticed" is any alert of level 3 or more**, the lowest that Wazuh writes by default. With level 10, Wazuh noticed 12 of the 30 tools, 11 of the 19 sessions and one address of the ordinary traffic.
- **Wazuh noticed nothing that Atalaya missed.** Atalaya also noticed Arjun, davtest, WhatWeb, x8 and three short ARTEX sessions. It blocks 22 of the 30 tools and 16 of the 19 sessions. Wazuh gave level 10 to three that Atalaya only notices: dirsearch, the Metasploit scanner and one ARTEX session.
- **Most of the 165 alerts are not mistakes in the rules.** 161 are level 5 notices about pages that failed, and Wazuh does not block for them.
- **Time.** We wrote one attack at a time and measured until the notice was in the output, and until the response started: a script in Wazuh, the `deny` file in Atalaya. Ten attacks for Wazuh, twelve for Atalaya. Wazuh reads each log every two seconds by default. With `logcollector.loop_timeout=1` it was faster, although two of the ten notices took more than four seconds to be written.

**Feature by feature, with Atalaya 0.5.1.** We read the documentation of Wazuh; we did not measure these.

| | Atalaya | Wazuh |
|---|---|---|
| Attacks on a website | yes | yes |
| Offensive tools by name and by behaviour, ARTEX included | yes | in part: it sees the attacks, not which tool it was |
| Logins, new accounts and administrators | Linux | Linux, Windows and macOS |
| Changes in files | Linux, once a minute | yes, also at the moment and saying who did it |
| Programs with known flaws | Debian and Ubuntu | many systems |
| Several servers | over SSH, without installing anything, only watching | an agent on each one, which can also block |
| MITRE ATT&CK | yes | yes |
| Configuration checks, compliance reports, cloud services | no | yes |
| What you install | one program without dependencies | manager, indexer, dashboard and agents |

If you already have Wazuh, keep it and use Atalaya next to it for the website.

## The table of features

We read the documentation and, where we had it, the code of each project on 31 December 2026. "Blocks on your server" is in part when the block is made by another product, or when it only sends the attacker to a decoy. "Languages" counts those of the program or its guide. A dash means that we did not find it, not that it cannot be done.

## The table of paid products

We have no licences for these products, so nothing here was measured. We read what each company publishes about its product on 31 December 2026: the page linked in the table and, when needed, its documentation. A dash means that we did not find it there, not that it cannot be done.

- "In part" for DataDome: it inspects requests to recognize bots, and your server sends the data to its service. For CrowdStrike Falcon: the agent runs on your computer and reports to its cloud.
- "Deals with bots" says that the product offers it, sometimes at an extra price.
- Prices are in US dollars, without taxes, and change. AWS announces a new way of charging from 1 February 2027. FortiWeb is the Fortinet product that protects websites; FortiGate is a network firewall.
- Atalaya deals with bots only in part: it knows their names and some of their behaviour, but it cannot show a challenge.

## The rule about Fortinet

Rule AT-0036 looks for the web addresses used to test ten published flaws: CVE-2018-13379, CVE-2022-39952, CVE-2022-40684, CVE-2023-34993, CVE-2024-55591, CVE-2025-25257, CVE-2025-64446, CVE-2026-35616, CVE-2026-39808 and CVE-2026-142383. We took the addresses from public templates and wrote the expression ourselves. It is a sign, so it needs a second one before it blocks. If you administer a Fortinet device through this web server, put your address in the allow file.
