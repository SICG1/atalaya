# Atalaya

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | **Français** | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya lit le journal de votre serveur web, reconnaît les outils offensifs comme ARTEX, HexStrike, sqlmap ou Nuclei, et peut les bloquer avec nftables. C'est un petit programme Python, sans dépendance. Chaque décision explique sa raison.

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

## Quand il bloque

1. Un outil donne son nom ou y cache une attaque.
2. En dix minutes arrivent deux types de signal différents, dans des requêtes séparées, dont une attaque.
3. Quelqu'un cherche des secrets, les panneaux de plusieurs produits et beaucoup de pages inexistantes.
4. Un outil qui n'est pas un navigateur demande en une minute 20 pages différentes qui n'existent pas, sans venir d'aucun lien.
5. Un outil qui n'est pas un navigateur échoue 30 fois en une minute à la page de connexion.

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

À utiliser sur vos serveurs ou sur ceux que vous avez le droit de protéger. [Licence MIT](LICENSE). Les corrections de cette traduction sont bienvenues : [CONTRIBUTING.md](CONTRIBUTING.md).
