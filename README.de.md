<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="Version 0.8.2" src="https://img.shields.io/badge/Version-0.8.2-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="Abhängigkeiten keine" src="https://img.shields.io/badge/Abhängigkeiten-keine-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="Sprachen 10" src="https://img.shields.io/badge/Sprachen-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="Regeln 54" src="https://img.shields.io/badge/Regeln-54-ff7a5c"></a>
<a href="LICENSE"><img alt="Lizenz MIT" src="https://img.shields.io/badge/Lizenz-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="Bug Bounty Ruhmeshalle" src="https://img.shields.io/badge/Bug%20Bounty-Ruhmeshalle-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | **Deutsch** | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya liest das Protokoll Ihres Webservers, erkennt Angriffswerkzeuge wie ARTEX, HexStrike, sqlmap oder Nuclei und kann sie mit nftables sperren. Es ist ein kleines Python-Programm ohne Abhängigkeiten. Jede Entscheidung nennt ihren Grund.

![Was Atalaya liest, wie es entscheidet und was es tut](docs/img/flow.de.svg)

## Mit einem vorhandenen Protokoll ausprobieren

Sie brauchen Python 3.11 oder neuer. Dieser Befehl liest nur. Gelesen wird das Format *combined*, der Standard von nginx und Apache, auch als `.gz`.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## Sprache wählen

Atalaya nutzt die Sprache des Systems. Für eine andere ersetzen Sie `es` durch das gewünschte Kürzel: `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru` oder `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## Ein laufendes Protokoll verfolgen

Es beobachtet nur. Lassen Sie es einige Tage so laufen und prüfen Sie, was gesperrt worden wäre.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## Das Panel öffnen

Der erste Befehl zeigt eine Adresse mit einem Zugangsschlüssel: Öffnen Sie sie im Browser. Mit dem zweiten öffnen Sie das Panel eines Servers von Ihrem Computer aus. Es gibt je eine Ansicht für Analyse, Ermittlung, Leitung und Verwaltung.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## Sperren

Schreiben Sie Ihre eigenen Adressen in `allow.txt`, eine pro Zeile: Büro, Überwachung und genehmigte Tester. Danach unter Linux und als root:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## Berichte, Hinweise und Sperren in nginx

`--html` schreibt einen Bericht für den Browser. `--known` liest eine Liste von Angreifern, eine Adresse pro Zeile. `--notify` meldet jede Sperre an einen Chat. `--nginx` sperrt in nginx und funktioniert hinter einem Proxy, wenn nginx die echte Adresse kennt.

Atalaya liest 19 Arten von Protokollen, meldet an 40 Orte und sperrt an 16: Slack, Teams, Telegram, Splunk, Elasticsearch, Jira, Apache, Cloudflare, ufw und andere. Sie finden sie mit `atalaya connectors` und in der [Liste der Konnektoren](docs/connectors.md) auf Englisch. Dort steht auch, welche mit dem echten Dienst getestet wurden.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## Überwachen Sie auch den Server

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Wer hineinkommt.** Geben Sie `/var/log/auth.log` an, oder `journal:`, wenn es diese Datei nicht gibt. Gesperrt wird nach 8 falschen Passwörtern in zehn Minuten oder 20 an einem Tag, auch auf Port 22. Gelingt nach vielen Fehlversuchen eine Anmeldung, wird das immer gemeldet. Tragen Sie zuerst Ihre eigene Adresse in die Erlaubnisdatei ein.
- **Konten und Dateien.** Neue Konten und Administratoren werden gemeldet. `--files` prüft einen Ordner jede Minute.
- **Programme.** `--programs` fragt einmal täglich nach bekannten Lücken. Es funktioniert unter Debian und Ubuntu und sendet Namen und Versionen der Programme an osv.dev.
- **Andere Server.** `ssh://server/pfad` liest ein Protokoll über SSH, ohne dort etwas zu installieren. Es überwacht nur und sperrt nicht.

Um das ganze Netzwerk zu überwachen, entscheidet Atalaya anhand dessen, was [Suricata](https://suricata.io) in jedem Paket sieht: infizierte Rechner, Angriffe von innen und Angriffe über jedes Protokoll. Siehe die [Netzwerkanleitung](docs/network.md) auf Englisch.

## Fragen Sie Ihren Assistenten

Jeder Assistent mit MCP liest die Warnungen und beantwortet Fragen wie: Ist heute Nacht jemand in den Server eingedrungen? Tragen Sie dort einen der beiden letzten Befehle als MCP-Server ein:

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

Der zweite Befehl nutzt das Panel dieses Computers, der dritte das eines Servers über SSH. Der Assistent kann nur lesen: Er sperrt nichts, schließt keine Warnung und ändert die Datenbank nicht. Seiten und Namen, die er liest, stammen von Angreifern. Prüfen Sie also, bevor Sie handeln. Was er liest, geht an den Anbieter des Assistenten.

## Wann gesperrt wird

1. Ein Werkzeug nennt seinen Namen oder versteckt darin einen Angriff.
2. Innerhalb von zehn Minuten kommen zwei verschiedene Arten von Signalen in getrennten Anfragen, und eine ist ein Angriff.
3. Jemand sucht Geheimnisse, Verwaltungsseiten mehrerer Produkte und viele Seiten, die es nicht gibt.
4. Ein Werkzeug, das kein Browser ist, fragt in einer Minute 20 verschiedene Seiten ab, die es nicht gibt, ohne über einen Link zu kommen.
5. Ein Werkzeug, das kein Browser ist, scheitert in einer Minute 30-mal an der Anmeldeseite.

Außerdem kennt Atalaya die Seite von 38.400 veröffentlichten Schwachstellen (CVE): Die Warnung nennt die Nummer und sagt, ob Angreifer sie derzeit ausnutzen.

## Vergleich

| | Gesperrte Angriffswerkzeuge | Gesperrte ARTEX-Sitzungen | Gesperrte Adressen im normalen Verkehr |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Dieselben Protokolle und die mitgelieferten Regeln jedes Programms, 31. Dezember 2026. Die Tabelle mit zwölf weiteren Projekten steht in der [englischen Anleitung](README.md#how-it-compares).

## Grenzen

Eine Sperre dauert eine Stunde und wächst mit jeder Wiederholung bis zu einem Tag, höchstens 20 pro Stunde. Hinter einem Proxy oder CDN sperren Sie mit `--nginx`. Atalaya sieht den Inhalt der Anfragen nicht, und ein geduldiger Angreifer kann durchkommen. Es ist eine weitere Schicht und ersetzt keine Aktualisierungen. Einzelheiten in der [englischen Anleitung](README.md).

**Haben Sie eine Schwachstelle in Atalaya gefunden?** Melden Sie sie vertraulich und kommen Sie in die [Ruhmeshalle](HALL_OF_FAME.md). Die Regeln stehen in [SECURITY.md](SECURITY.md).

Nur für eigene Server oder solche, die Sie schützen dürfen. [MIT-Lizenz](LICENSE). Korrekturen dieser Übersetzung sind willkommen: [CONTRIBUTING.md](CONTRIBUTING.md).
