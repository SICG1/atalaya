<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="版本 0.8.3" src="https://img.shields.io/badge/版本-0.8.3-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="依赖 无" src="https://img.shields.io/badge/依赖-无-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="语言 10" src="https://img.shields.io/badge/语言-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="规则 54" src="https://img.shields.io/badge/规则-54-ff7a5c"></a>
<a href="LICENSE"><img alt="许可证 MIT" src="https://img.shields.io/badge/许可证-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="漏洞奖励计划 名人堂" src="https://img.shields.io/badge/漏洞奖励计划-名人堂-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | **中文** | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya 读取您的 Web 服务器日志，识别 ARTEX、HexStrike、sqlmap、Nuclei 等攻击工具，并可用 nftables 将其封禁。它是一个小型 Python 程序，没有任何依赖。每个决定都会说明原因。

![Atalaya 读取什么、如何判断、做什么](docs/img/flow.zh.svg)

## 用已有的日志试一试

需要 Python 3.11 或更高版本。此命令只读取。支持 nginx 和 Apache 默认的 *combined* 格式，也支持 `.gz` 文件。

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## 选择语言

Atalaya 使用系统语言。如需其他语言，请把 `es` 换成所需代码：`de`、`en`、`es`、`fr`、`it`、`ja`、`ko`、`pt`、`ru` 或 `zh`。

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## 跟踪实时日志

它只观察。请先这样运行几天，再检查哪些地址本会被封禁。

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## 打开面板

第一条命令会显示带有访问密钥的地址，请在浏览器中打开。第二条命令让您从自己的电脑打开服务器上的面板。分析员、调查员、主管和管理员各有专用视图。

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## 封禁

把您自己的地址写入 `allow.txt`，每行一个：办公室、监控系统和获得授权的测试人员。然后在 Linux 上以 root 身份运行：

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## 报告、通知和在 nginx 中封禁

`--html` 生成可在浏览器中打开的报告。`--known` 读取攻击者名单，每行一个地址。`--notify` 在每次封禁时通知聊天工具。`--nginx` 在 nginx 中封禁，只要 nginx 知道真实地址，在代理之后也有效。

Atalaya 可读取 19 种日志，通知 40 个地方，并在 16 个地方封禁：Slack、Teams、Telegram、Splunk、Elasticsearch、Jira、Apache、Cloudflare、ufw 等。使用 `atalaya connectors` 或[英文连接器列表](docs/connectors.md)查看，其中注明了哪些已用真实服务测试。

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## 同时监视服务器

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **谁在登录。** 指定 `/var/log/auth.log`；没有该文件时使用 `journal:`。十分钟内输错 8 次或一天内输错 20 次密码即被封锁，22 端口也一样。若有人在多次失败后成功登录，一定会通知您。请先把自己的地址写入允许文件。
- **账户和文件。** 新账户和新管理员都会通知。`--files` 每分钟检查一次文件夹。
- **程序。** `--programs` 每天查询一次已知漏洞。支持 Debian 和 Ubuntu，会把程序名称和版本发送到 osv.dev。
- **其他服务器。** `ssh://服务器/路径` 通过 SSH 读取日志，无需在那里安装任何东西。只监视，不封锁。

要监视整个网络，Atalaya 会根据 [Suricata](https://suricata.io) 在每个数据包中看到的内容做出决定：受感染的电脑、内部攻击以及任何协议的攻击。详见英文[网络指南](docs/network.md)。

## 向您的助手提问

任何支持 MCP 的助手都可以读取警报，并回答这样的问题：昨晚有人进入服务器吗？请将最后两条命令之一作为 MCP 服务器添加到助手中：

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

第二条命令使用本机的面板，第三条通过 SSH 使用服务器上的面板。助手只能读取：不会封禁、不会关闭警报，也不会修改数据库。它读到的页面和名称由攻击者写成，请先核实再行动。它读到的内容会发送给提供该助手的公司。

## 何时封禁

1. 工具自报名称，或在名称中隐藏攻击。
2. 十分钟内在不同请求中出现两类不同的信号，且其中一类是攻击。
3. 有人同时寻找机密、多种产品的管理面板和大量不存在的页面。
4. 非浏览器的工具在一分钟内请求 20 个不存在的不同页面，且不是通过任何链接进入。
5. 非浏览器的工具在一分钟内在登录页面失败 30 次。

Atalaya 还了解 38,400 个已公开漏洞（CVE）对应的页面：警报会给出漏洞编号，并说明攻击者目前是否正在利用它。

## 对比

| | 封禁的攻击工具 | 封禁的 ARTEX 会话 | 普通流量中被封禁的地址 |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

使用相同的日志和每个程序自带的规则，测量于 2026 年 12 月 31 日。与另外十二个项目的对比表见[英文指南](README.md#how-it-compares)。

## 局限

封禁持续一小时，每次重复都会延长，最长一天，每小时最多 20 次。在代理或 CDN 之后，请使用 `--nginx` 封禁。Atalaya 看不到请求内容，有耐心的攻击者可能会通过。它只是多一层防护，不能代替更新。详情见[英文指南](README.md)。

**在 Atalaya 中发现了漏洞？** 请私下报告，您的名字将进入[名人堂](HALL_OF_FAME.md)。规则见 [SECURITY.md](SECURITY.md)。

请仅用于您自己的或获准保护的服务器。[MIT 许可证](LICENSE)。欢迎改进本翻译：[CONTRIBUTING.md](CONTRIBUTING.md)。
