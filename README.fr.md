<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="version 0.8.2" src="https://img.shields.io/badge/version-0.8.2-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="dépendances aucune" src="https://img.shields.io/badge/dépendances-aucune-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="langues 10" src="https://img.shields.io/badge/langues-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="règles 54" src="https://img.shields.io/badge/règles-54-ff7a5c"></a>
<a href="LICENSE"><img alt="licence MIT" src="https://img.shields.io/badge/licence-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="programme de failles tableau d’honneur" src="https://img.shields.io/badge/programme%20de%20failles-tableau%20d’honneur-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | **Français** | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya lit le journal de votre serveur web, reconnaît les outils offensifs comme ARTEX, HexStrike, sqlmap ou Nuclei, et peut les bloquer avec nftables. C'est un petit programme Python, sans dépendance. Chaque décision explique sa raison.

![Ce qu'Atalaya lit, comment elle décide et ce qu'elle fait](docs/img/flow.fr.svg)

## Essayez-le sur un journal existant

Il faut Python 3.11 ou plus récent. Cette commande ne fait que lire. Le format accepté est *combined*, celui de nginx et d'Apache par défaut, y compris en `.gz`.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## Choisissez votre langue

Atalaya utilise la langue du système. Pour en choisir une autre, remplacez `es` par le code voulu : `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru` ou `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## Suivez un journal en direct

Il observe seulement. Laissez-le ainsi quelques jours et vérifiez ce qu'il aurait bloqué.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## Ouvrez le panneau

La première commande affiche une adresse avec une clé d'accès : ouvrez-la dans le navigateur. La seconde permet d'ouvrir, depuis votre ordinateur, le panneau d'un serveur. Il y a une vue pour l'analyste, l'enquêteur, le responsable et l'administrateur.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## Bloquez

Écrivez vos propres adresses dans `allow.txt`, une par ligne : bureau, supervision et testeurs autorisés. Ensuite, sous Linux et en root :

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## Rapports, alertes et blocage dans nginx

`--html` écrit un rapport pour le navigateur. `--known` lit une liste d'attaquants, une adresse par ligne. `--notify` prévient une messagerie à chaque blocage. `--nginx` bloque dans nginx et fonctionne derrière un proxy, si nginx connaît l'adresse réelle.

Atalaya lit 19 types de journaux, prévient 40 endroits et bloque dans 16 : Slack, Teams, Telegram, Splunk, Elasticsearch, Jira, Apache, Cloudflare, ufw et d'autres. Voyez-les avec `atalaya connectors` et dans la [liste des connecteurs](docs/connectors.md), en anglais, qui indique lesquels ont été testés avec le service réel.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## Surveillez aussi le serveur

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Qui entre.** Indiquez `/var/log/auth.log`, ou `journal:` si ce fichier n'existe pas. Il bloque après 8 mots de passe erronés en dix minutes ou 20 en un jour, y compris sur le port 22, et prévient toujours quand quelqu'un entre après de nombreux échecs. Ajoutez d'abord votre adresse au fichier des adresses autorisées.
- **Comptes et fichiers.** Il signale les nouveaux comptes et administrateurs. `--files` contrôle un dossier chaque minute.
- **Programmes.** `--programs` consulte une fois par jour les failles connues. Fonctionne sur Debian et Ubuntu et envoie les noms et versions des programmes à osv.dev.
- **Autres serveurs.** `ssh://serveur/chemin` lit un journal par SSH, sans rien installer. Il surveille seulement, sans bloquer.

Pour surveiller tout le réseau, Atalaya décide avec ce que [Suricata](https://suricata.io) voit dans chaque paquet : ordinateurs infectés, attaques internes et attaques par n'importe quel protocole. Voyez le [guide du réseau](docs/network.md), en anglais.

## Interrogez votre assistant

Tout assistant avec MCP lit les alertes et répond à des questions comme : quelqu'un est-il entré sur le serveur cette nuit ? Ajoutez-lui l'une des deux dernières commandes comme serveur MCP :

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

La deuxième commande utilise le panneau de cet ordinateur, la troisième celui d'un serveur par SSH. L'assistant peut seulement lire : il ne bloque rien, ne ferme aucune alerte et ne modifie pas la base. Les pages et les noms qu'il lit ont été écrits par des attaquants : vérifiez avant d'agir. Ce qu'il lit est envoyé à l'entreprise qui fournit l'assistant.

## Quand il bloque

1. Un outil donne son nom ou y cache une attaque.
2. En dix minutes arrivent deux types de signal différents, dans des requêtes séparées, dont une attaque.
3. Quelqu'un cherche des secrets, les panneaux de plusieurs produits et beaucoup de pages inexistantes.
4. Un outil qui n'est pas un navigateur demande en une minute 20 pages différentes qui n'existent pas, sans venir d'aucun lien.
5. Un outil qui n'est pas un navigateur échoue 30 fois en une minute à la page de connexion.

Il connaît aussi la page de 38 400 failles publiées (CVE) : l'alerte donne le numéro de la faille et dit si des attaquants l'utilisent actuellement.

## Comparaison

| | Outils offensifs bloqués | Sessions ARTEX bloquées | Adresses bloquées dans un trafic ordinaire |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Les mêmes journaux et les règles d'origine de chaque programme, le 31 décembre 2026. Le tableau avec douze autres projets est dans le [guide en anglais](README.md#how-it-compares).

## Limites

Un blocage dure une heure et s'allonge à chaque répétition, jusqu'à un jour, avec 20 au plus par heure. Derrière un proxy ou un CDN, bloquez avec `--nginx`. Atalaya ne voit pas le contenu des requêtes et un attaquant patient peut passer. C'est une couche de plus, qui ne remplace pas les mises à jour. Détails dans le [guide en anglais](README.md).

**Vous avez trouvé une faille dans Atalaya ?** Signalez-la en privé et entrez au [tableau d'honneur](HALL_OF_FAME.md). Les règles sont dans [SECURITY.md](SECURITY.md).

À utiliser sur vos serveurs ou sur ceux que vous avez le droit de protéger. [Licence MIT](LICENSE). Les corrections de cette traduction sont bienvenues : [CONTRIBUTING.md](CONTRIBUTING.md).
