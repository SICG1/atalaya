# How we compared

Measured on 31 December 2026. If a line about your project is wrong or out of date, open an issue and we will correct it.

## The four programs

| Program | Version | What was switched on |
|---|---|---|
| Atalaya | 0.2.0 | Its 20 rules, as they come |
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
- **CrowdSec was sooner in the long sessions where ARTEX hid its name.** In one of them Atalaya needed 1,244 requests. CrowdSec reacts to many missing pages in a few seconds. Atalaya does not, because search engines do that too.
- **The ARTEX logs are not public**, because they contain addresses of the sites that were tested. You cannot repeat that part.
- The ordinary traffic is small and old. Measure on your own site before you block.
- Of the five addresses that CrowdSec blocked in the ordinary traffic, four were crawlers and one was looking for administration pages. The bot blocker refuses many crawlers on purpose, so its 66 are not all mistakes. Fail2ban blocked two old programs.

## The table of features

We read the documentation and, where we had it, the code of each project on 31 December 2026. "Blocks on your server" is in part when the block is made by another product, or when it only sends the attacker to a decoy. "Languages" counts those of the program or its guide. A dash means that we did not find it, not that it cannot be done.
