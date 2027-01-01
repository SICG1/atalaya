<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="버전 0.8.0" src="https://img.shields.io/badge/버전-0.8.0-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="의존성 없음" src="https://img.shields.io/badge/의존성-없음-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="언어 10" src="https://img.shields.io/badge/언어-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="규칙 54" src="https://img.shields.io/badge/규칙-54-ff7a5c"></a>
<a href="LICENSE"><img alt="라이선스 MIT" src="https://img.shields.io/badge/라이선스-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="버그 바운티 명예의 전당" src="https://img.shields.io/badge/버그%20바운티-명예의%20전당-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | **한국어**

Atalaya는 웹 서버 로그를 읽어 ARTEX, HexStrike, sqlmap, Nuclei 같은 공격 도구를 알아보고 nftables로 차단할 수 있습니다. 의존성이 없는 작은 Python 프로그램이며, 모든 판정에는 이유가 표시됩니다.

![Atalaya가 읽는 것, 판단 방법, 하는 일](docs/img/flow.ko.svg)

## 가지고 있는 로그로 시험하기

Python 3.11 이상이 필요합니다. 이 명령은 읽기만 합니다. nginx와 Apache의 기본 형식인 *combined*를 지원하며 `.gz` 파일도 읽습니다.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## 언어 선택

Atalaya는 시스템 언어를 사용합니다. 다른 언어를 쓰려면 `es`를 원하는 코드로 바꾸세요: `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru`, `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## 실시간 로그 따라가기

관찰만 합니다. 며칠 동안 이대로 두고 무엇이 차단되었을지 확인하세요.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## 패널 열기

첫 번째 명령은 접속 키가 포함된 주소를 표시합니다. 브라우저에서 여십시오. 두 번째 명령을 사용하면 자신의 컴퓨터에서 서버의 패널을 열 수 있습니다. 분석가, 조사관, 책임자, 관리자를 위한 화면이 각각 있습니다.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## 차단하기

본인의 주소를 `allow.txt`에 한 줄에 하나씩 적으세요(사무실, 모니터링, 허가된 테스터). 그런 다음 Linux에서 root로 실행합니다:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## 보고서, 알림, nginx에서의 차단

`--html`은 브라우저용 보고서를 작성합니다. `--known`은 한 줄에 주소 하나씩 적힌 공격자 목록을 읽습니다. `--notify`는 차단할 때마다 채팅으로 알립니다. `--nginx`는 nginx 안에서 차단하며, nginx가 실제 주소를 알고 있으면 프록시 뒤에서도 작동합니다.

Atalaya는 19가지 로그를 읽고, 40곳에 알리며, 16곳에서 차단합니다. Slack, Teams, Telegram, Splunk, Elasticsearch, Jira, Apache, Cloudflare, ufw 등입니다. `atalaya connectors`와 [영어 목록](docs/connectors.md)에서 볼 수 있으며, 실제 서비스로 시험한 것도 표시되어 있습니다.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## 서버도 지켜보기

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **로그인.** `/var/log/auth.log`를 지정하고, 그 파일이 없으면 `journal:`을 사용합니다. 10분에 8번 또는 하루에 20번 비밀번호를 틀리면 22번 포트까지 차단합니다. 여러 번 실패한 뒤 누군가 들어오면 항상 알립니다. 먼저 자신의 주소를 허용 파일에 적으십시오.
- **계정과 파일.** 새 계정과 새 관리자를 알립니다. `--files`는 폴더를 매분 확인합니다.
- **프로그램.** `--programs`는 알려진 결함을 하루에 한 번 조회합니다. Debian과 Ubuntu에서 작동하며 프로그램 이름과 버전을 osv.dev로 보냅니다.
- **다른 서버.** `ssh://서버/경로`는 SSH로 로그를 읽으며 그곳에 아무것도 설치하지 않습니다. 지켜보기만 하고 차단하지 않습니다.

네트워크 전체를 감시하려면 [Suricata](https://suricata.io)가 각 패킷에서 본 내용을 바탕으로 Atalaya가 판단합니다. 감염된 컴퓨터, 내부 공격, 모든 프로토콜의 공격을 알 수 있습니다. 영어 [네트워크 안내](docs/network.md)를 참조하십시오.

## 도우미에게 물어보기

MCP를 지원하는 도우미라면 무엇이든 경보를 읽고, "어젯밤 누가 서버에 들어왔나요?" 같은 질문에 답합니다. 마지막 두 명령 중 하나를 MCP 서버로 추가하십시오.

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

두 번째 명령은 이 컴퓨터의 패널을, 세 번째 명령은 SSH로 서버의 패널을 사용합니다. 도우미는 읽기만 합니다. 차단하거나 경보를 닫거나 데이터를 바꾸지 않습니다. 도우미가 읽는 페이지와 이름은 공격자가 쓴 것이므로 행동하기 전에 확인하십시오. 읽은 내용은 도우미를 제공하는 회사로 전송됩니다.

## 차단하는 경우

1. 도구가 이름을 밝히거나 이름 안에 공격을 숨긴 경우.
2. 10분 안에 서로 다른 요청에서 두 종류의 신호가 나타나고 그중 하나가 공격인 경우.
3. 비밀 정보, 여러 제품의 관리 화면, 존재하지 않는 많은 페이지를 찾는 경우.
4. 브라우저가 아닌 도구가 어떤 링크도 거치지 않고 1분 안에 존재하지 않는 서로 다른 페이지 20개를 요청합니다.
5. 브라우저가 아닌 도구가 로그인 페이지에서 1분 안에 30번 실패합니다.

Atalaya는 공개된 결함(CVE) 38,400개의 페이지도 알고 있습니다. 경보는 결함 번호와 공격자가 현재 악용하는지를 알려 줍니다.

## 비교

| | 차단한 공격 도구 | 차단한 ARTEX 세션 | 일반 트래픽에서 차단한 주소 |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

같은 로그와 각 프로그램의 기본 규칙으로 2026년 12월 31일에 측정했습니다. 다른 12개 프로젝트와의 비교표는 [영어 안내서](README.md#how-it-compares)에 있습니다.

## 한계

차단은 한 시간 지속되고 반복될 때마다 최대 하루까지 늘어나며, 시간당 최대 20건입니다. 프록시나 CDN 뒤에서는 `--nginx`로 차단하십시오. Atalaya는 요청의 내용을 볼 수 없으며, 인내심 있는 공격자는 통과할 수 있습니다. 추가 방어 계층일 뿐 업데이트를 대신하지 않습니다. 자세한 내용은 [영어 안내서](README.md)를 보세요.

**Atalaya에서 취약점을 찾으셨습니까?** 비공개로 알려 주시면 [명예의 전당](HALL_OF_FAME.md)에 이름이 올라갑니다. 규칙은 [SECURITY.md](SECURITY.md)에 있습니다.

본인의 서버나 보호 권한이 있는 서버에서만 사용하세요. [MIT 라이선스](LICENSE). 번역 수정을 환영합니다: [CONTRIBUTING.md](CONTRIBUTING.md).
