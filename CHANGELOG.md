# Changelog

## 0.8.3 (31 December 2026)

- **Update, please.** A request with an invented method, such as `SCAN` or `LOGIN` instead of `GET`, was not looked at by the rules for websites. Now it is.

## 0.8.2 (31 December 2026)

- An incomplete event of the network sensor no longer stops the watch.
- An alert whose sender may be false no longer adds up with other signs, the name of a program cannot make an attack count less, and a block of IPv6 never includes an address of this computer.

## 0.8.1 (31 December 2026)

- With the network sensor, a false address can no longer have its real owner blocked, and neither can a link with attacks left for a search engine.

## 0.8.0 (31 December 2026)

- Watches the whole network: `network:` reads what Suricata sees and decides with it. [Guide](docs/network.md).
- Alarms for computers of yours that behave as if they had malware, or that attack others. Notices who tries many doors.
- With `--block` it also protects what is behind the computer where it runs, containers included.
- A program that only says it is a search engine no longer hides its attacks while the DNS answers. In 150 days of real traffic it blocks 179 addresses.

## 0.7.0 (31 December 2026)

- New rules for famous flaws of VPNs, firewalls and routers, of business programs and of web platforms, and for the doors that other attackers left.
- Finds code hidden in the name of the program and in the referring page, and more forgotten keys and backups.
- In 150 days of real traffic it blocks 173 addresses, 44 more than 0.5.1. We read every one, and none was an ordinary visitor.
- The table of published flaws understands other ways to write the same page, and a page on another site can no longer use it to have a visitor blocked.
- Compared with Suricata, in [docs/comparison.md](docs/comparison.md#next-to-suricata).

## 0.6.0 (31 December 2026)

- Knows the page of 38,400 published flaws, among them those of 5,700 WordPress plugins. The alert gives the number of the flaw and says if attackers are using it.
- Blocks who tries published flaws of several products that the site does not have.
- In 150 days of real traffic it blocks 20 more attackers than 0.5.1, and we read every one. Each request costs half a microsecond more.

## 0.5.1 (31 December 2026)

- In the journal, `sudo` is believed only under its own name. Somebody with an account on the server could use it to pretend to be SSH and raise false alarms.
- The guide explains how to connect any assistant with MCP.

## 0.5.0 (31 December 2026)

- Watches the server too: passwords tried over SSH, who enters after many failures, new accounts and administrators.
- `--files` tells which files are added, changed or deleted, and raises the alarm for a program among the uploads.
- `--programs` lists installed programs with known flaws, on Debian and Ubuntu.
- Reads the log of other servers with `ssh://server/path`, and the system journal with `journal:`.
- `atalaya mcp` lets an assistant read the alerts. It cannot change anything.
- In the journal, only the system itself can announce a login or a new account.
- 40 places to tell and 16 where to block, each one in a short file: `atalaya connectors`, `--notify` and `--wall`, which can be repeated.
- Reads 19 kinds of log, also from Docker, Podman, Kubernetes and CloudWatch.
- Each rule has its number in MITRE ATT&CK, and rules can be written for the system log and for files.

## 0.4.0

- A web panel, `atalaya panel`, with a view for the analyst, the investigator, the team lead and the administrator.
- Recognizes 32 tools by the way they present themselves. We ran most of them to check it.
- Blocks programs that pretend to be a browser that does not exist, and programs that repeat attacks.
- Notices who tries many parameter names, and browsers that guess pages or passwords.
- Reads and checks logs almost twice as fast, and blocks 26 milliseconds after the attack.
- Asks the DNS whether a search engine is who it says it is.
- Compared with Wazuh, using the same logs.

## 0.3.0

- Blocks a tool that guesses 20 missing pages in one minute, or fails 30 times in one minute on a login page. Browsers are left out, because another site can make them do it.
- Recognizes ten published flaws of Fortinet products.
- `--nginx` blocks inside nginx, also behind a proxy.
- `--known` reads lists of known attackers, `--notify` tells a chat about each block, and `--html` writes a report.
- Reads the JSON logs of Caddy, Traefik and nginx.
- Comparison with twelve paid products, and an example to run it as a service.

## 0.2.0

- Ten languages for the messages and the guide, with `--lang` or `ATALAYA_LANG`.
- Rule titles in other languages moved from the rules to `atalaya/locales/`.
- Comparison with other projects, measured on the same logs.

## 0.1.0

First version: 20 rules, `scan`, `watch`, blocking with nftables, and a comparison between versions.
