<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="versione 0.8.2" src="https://img.shields.io/badge/versione-0.8.2-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="dipendenze nessuna" src="https://img.shields.io/badge/dipendenze-nessuna-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="lingue 10" src="https://img.shields.io/badge/lingue-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="regole 54" src="https://img.shields.io/badge/regole-54-ff7a5c"></a>
<a href="LICENSE"><img alt="licenza MIT" src="https://img.shields.io/badge/licenza-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="programma di falle albo d’onore" src="https://img.shields.io/badge/programma%20di%20falle-albo%20d’onore-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | **Italiano** | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya legge il registro del server web, riconosce strumenti offensivi come ARTEX, HexStrike, sqlmap o Nuclei e può bloccarli con nftables. È un piccolo programma in Python, senza dipendenze. Ogni decisione spiega il motivo.

![Cosa legge Atalaya, come decide e cosa fa](docs/img/flow.it.svg)

## Provarlo con un registro esistente

Serve Python 3.11 o più recente. Questo comando legge soltanto. Accetta il formato *combined*, predefinito in nginx e Apache, anche in file `.gz`.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## Scegliere la lingua

Atalaya usa la lingua del sistema. Per sceglierne un'altra, sostituire `es` con il codice desiderato: `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru` o `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## Seguire un registro in diretta

Osserva soltanto. Lasciarlo così alcuni giorni e controllare che cosa avrebbe bloccato.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## Apra il pannello

Il primo comando mostra un indirizzo con una chiave di accesso: lo apra nel browser. Il secondo permette di aprire dal suo computer il pannello di un server. C'è una vista per l'analista, l'investigatore, il responsabile e l'amministratore.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## Bloccare

Scrivere i propri indirizzi in `allow.txt`, uno per riga: ufficio, monitoraggio e tester autorizzati. Poi, su Linux e come root:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## Rapporti, avvisi e blocco dentro nginx

`--html` scrive un rapporto per il browser. `--known` legge un elenco di attaccanti, un indirizzo per riga. `--notify` avvisa una chat a ogni blocco. `--nginx` blocca dentro nginx e funziona dietro un proxy, se nginx conosce l'indirizzo reale.

Atalaya legge 19 tipi di registro, avvisa 40 luoghi e blocca in 16: Slack, Teams, Telegram, Splunk, Elasticsearch, Jira, Apache, Cloudflare, ufw e altri. Li vede con `atalaya connectors` e nell'[elenco dei connettori](docs/connectors.md), in inglese, che dice quali sono stati provati con il servizio reale.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## Sorvegli anche il server

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Chi entra.** Indichi `/var/log/auth.log`, o `journal:` dove quel file non esiste. Blocca chi sbaglia 8 password in dieci minuti o 20 in un giorno, anche sulla porta 22, e avvisa sempre se qualcuno entra dopo molti tentativi falliti. Prima metta il suo indirizzo nel file di quelli consentiti.
- **Account e file.** Avvisa dei nuovi account e amministratori. `--files` controlla una cartella ogni minuto.
- **Programmi.** `--programs` chiede una volta al giorno le falle note. Funziona su Debian e Ubuntu e invia nomi e versioni dei programmi a osv.dev.
- **Altri server.** `ssh://server/percorso` legge un registro via SSH, senza installare nulla. Sorveglia soltanto, non blocca.

Per sorvegliare tutta la rete, Atalaya decide con ciò che [Suricata](https://suricata.io) vede in ogni pacchetto: computer infetti, attacchi interni e attacchi con qualsiasi protocollo. Veda la [guida della rete](docs/network.md), in inglese.

## Chieda al suo assistente

Qualsiasi assistente con MCP legge gli avvisi e risponde a domande come: qualcuno è entrato nel server stanotte? Vi aggiunga uno degli ultimi due comandi come server MCP:

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

Il secondo comando usa il pannello di questo computer, il terzo quello di un server tramite SSH. L'assistente può solo leggere: non blocca, non chiude avvisi e non modifica i dati. Le pagine e i nomi che legge sono stati scritti da attaccanti, quindi verifichi prima di agire. Ciò che legge viene inviato all'azienda che fornisce l'assistente.

## Quando blocca

1. Uno strumento dice il proprio nome o vi nasconde un attacco.
2. In dieci minuti arrivano due tipi diversi di segnale, in richieste separate, e uno è un attacco.
3. Qualcuno cerca segreti, pannelli di più prodotti e molte pagine che non esistono.
4. Uno strumento che non è un browser chiede in un minuto 20 pagine diverse che non esistono, senza arrivare da alcun link.
5. Uno strumento che non è un browser sbaglia 30 volte in un minuto nella pagina di accesso.

Conosce anche la pagina di 38.400 falle pubblicate (CVE): l'avviso dà il numero della falla e dice se gli attaccanti la usano adesso.

## Confronto

| | Strumenti offensivi bloccati | Sessioni ARTEX bloccate | Indirizzi bloccati nel traffico normale |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Gli stessi registri e le regole predefinite di ogni programma, 31 dicembre 2026. La tabella con altri dodici progetti è nella [guida in inglese](README.md#how-it-compares).

## Limiti

Un blocco dura un'ora e cresce a ogni ripetizione, fino a un giorno, con al massimo 20 all'ora. Dietro un proxy o una CDN, blocchi con `--nginx`. Atalaya non vede il contenuto delle richieste e un attaccante paziente può passare. È un livello in più e non sostituisce gli aggiornamenti. Dettagli nella [guida in inglese](README.md).

**Ha trovato una falla in Atalaya?** La segnali in privato ed entri nell'[albo d'onore](HALL_OF_FAME.md). Le regole sono in [SECURITY.md](SECURITY.md).

Da usare su server propri o che si è autorizzati a proteggere. [Licenza MIT](LICENSE). Le correzioni di questa traduzione sono benvenute: [CONTRIBUTING.md](CONTRIBUTING.md).
