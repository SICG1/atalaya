# Atalaya

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | **Русский** | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya читает журнал веб-сервера, распознаёт инструменты атаки, такие как ARTEX, HexStrike, sqlmap или Nuclei, и может блокировать их через nftables. Это небольшая программа на Python без зависимостей. Каждое решение объясняет свою причину.

## Попробуйте на готовом журнале

Нужен Python 3.11 или новее. Эта команда только читает. Подходит формат *combined*, стандартный для nginx и Apache, в том числе файлы `.gz`.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## Выберите язык

Atalaya берёт язык системы. Чтобы выбрать другой, замените `es` нужным кодом: `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru` или `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## Следите за журналом

Программа только наблюдает. Оставьте её так на несколько дней и проверьте, что она заблокировала бы.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## Откройте панель

Первая команда показывает адрес с ключом доступа: откройте его в браузере. Вторая позволяет открыть панель сервера со своего компьютера. Есть отдельные виды для аналитика, исследователя, руководителя и администратора.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## Блокируйте

Запишите свои адреса в `allow.txt`, по одному в строке: офис, мониторинг и тех, кому разрешено тестирование. Затем в Linux от имени root:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## Отчёты, уведомления и блокировка в nginx

`--html` записывает отчёт для браузера. `--known` читает список атакующих, по одному адресу в строке. `--notify` сообщает в чат о каждой блокировке. `--nginx` блокирует внутри nginx и работает за прокси, если nginx знает настоящий адрес.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## Когда блокирует

1. Инструмент называет себя или прячет атаку в своём имени.
2. За десять минут приходят сигналы двух разных видов в отдельных запросах, и один из них — атака.
3. Кто-то ищет секреты, панели разных продуктов и множество несуществующих страниц.
4. Инструмент, не являющийся браузером, за минуту запрашивает 20 разных несуществующих страниц, не переходя ни по какой ссылке.
5. Инструмент, не являющийся браузером, за минуту 30 раз ошибается на странице входа.

## Сравнение

| | Заблокировано инструментов атаки | Заблокировано сеансов ARTEX | Заблокировано адресов в обычном трафике |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Одни и те же журналы и стандартные правила каждой программы, 31 декабря 2026 года. Таблица ещё с двенадцатью проектами — в [английском руководстве](README.md#how-it-compares).

## Ограничения

Блокировка длится час и растёт с каждым повтором до суток, не более 20 в час. За прокси или CDN блокируйте с помощью `--nginx`. Atalaya не видит содержимого запросов, и терпеливый атакующий может пройти. Это дополнительный слой защиты, он не заменяет обновления. Подробности — в [английском руководстве](README.md).

Используйте на своих серверах или на тех, которые вам разрешено защищать. [Лицензия MIT](LICENSE). Исправления перевода приветствуются: [CONTRIBUTING.md](CONTRIBUTING.md).
