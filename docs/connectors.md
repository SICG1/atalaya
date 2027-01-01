# Connectors

Atalaya reads from many places, tells many others and blocks in several at once. The last column says with which real program we tested each one. When it is empty, we wrote it from the official documentation and tested it against a server of our own, not against the real service. If you use one of those, [tell us how it went](https://github.com/SICG1/atalaya/issues).

`atalaya connectors` lists them, and `atalaya connectors slack` explains one.

## What it reads

**Text logs**, recognized without configuring anything:

| | Tested with |
|---|---|
| nginx, and everything that writes the *combined* or *common* format: Apache, Lighttpd, LiteSpeed, OpenResty, Tomcat, Varnish | nginx 1.24.0 and Apache 2.4.58 |
| HAProxy. To see the programs, add `http-request capture req.hdr(User-Agent) len 200` to your frontend | HAProxy 2.8.30 |
| IIS and the other logs with a `#Fields:` line | |
| Nginx Proxy Manager | |
| AWS Application Load Balancer and CloudFront | |
| The system log and the journal of Linux | Ubuntu 24.04 |

**JSON logs**: Caddy, Traefik, nginx, Cloudflare Logpush, AWS WAF, Google Cloud, Azure Application Gateway, Akamai DataStream, Vercel, Istio, Kong, Suricata, Zeek and the Elastic Common Schema. Caddy 2.11.9 and Traefik 3.8.3 were tested with the real program; the others, with lines written from their documentation. Each one is a few lines in [formats.toml](../atalaya/formats.toml).

**Places**, instead of a file:

| | |
|---|---|
| `journal:` | The system journal |
| `ssh://server/path` and `ssh://server/journal:` | A log of another server |
| `docker:NAME`, `podman:NAME` | What a container writes |
| `kubernetes:SPACE/POD`, `kubernetes:SPACE/deployment/NAME`, `kubernetes:SPACE/app=NAME` | What one or several pods write |
| `cloudwatch:GROUP` | A log group of AWS, with the `aws` command |
| `-` | What another program writes to it, with `scan` and `watch` |

If your server is behind a balancer, its log must have the address of the visitor, not the one of the balancer.

## Whom it tells

```text
export ATALAYA_TELEGRAM_KEY=123456:ABC...
atalaya connectors --try 'telegram#chat=-1001234'
atalaya watch /var/log/nginx/access.log --notify 'telegram#chat=-1001234' --notify 'loki=https://loki.example.org#all'
```

- `--notify` can be repeated. Write the options after `#`, joined with `&`, and use quotes.
- Secrets are never written in the command: each one goes in the variable of the table. The address can go in `ATALAYA_NAME` too.
- It tells about blocks, about who entered after many failures and about alarms. Add `all` to also receive what only deserves a look.
- The address must be https, or be in this same computer. If your server has a certificate of your own, point `SSL_CERT_FILE` to it.
- What the attacker wrote is only sent to where logs and cases are kept and to e-mail, never to chats.

### Chats and phones

| | How to write it | Secret | Tested with |
|---|---|---|---|
| [Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) | `--notify 'slack=https://hooks.slack.com/services/...'` |  |  |
| [Discord](https://docs.discord.com/developers/resources/webhook) | `--notify 'discord=https://discord.com/api/webhooks/...'` |  |  |
| [Mattermost](https://docs.mattermost.com/developer/webhooks-incoming.html) | `--notify 'mattermost=https://chat.example.org/hooks/...'` |  |  |
| [Rocket.Chat](https://docs.rocket.chat/docs/integrations) | `--notify 'rocketchat=https://chat.example.org/hooks/...'` |  |  |
| [Microsoft Teams](https://learn.microsoft.com/en-us/connectors/teams/) | `--notify 'teams=https://...'` |  |  |
| [Google Chat](https://developers.google.com/workspace/chat/quickstart/webhooks) | `--notify 'googlechat=https://chat.googleapis.com/v1/spaces/...'` |  |  |
| [Telegram](https://core.telegram.org/bots/api#sendmessage) | `--notify 'telegram#chat=-1001234'` | `ATALAYA_TELEGRAM_KEY` |  |
| [Matrix](https://spec.matrix.org/latest/client-server-api/#sending-events-to-a-room) | `--notify 'matrix=https://matrix.example.org#room=!abc:example.org'` | `ATALAYA_MATRIX_KEY` |  |
| [Zulip](https://zulip.com/api/send-message) | `--notify 'zulip=https://chat.example.org#user=bot@example.org&channel=security'` | `ATALAYA_ZULIP_KEY` |  |
| [LINE](https://developers.line.biz/en/docs/messaging-api/sending-messages/) | `--notify 'line#to=U4af...'` | `ATALAYA_LINE_KEY` |  |
| [ntfy](https://docs.ntfy.sh/publish/#publish-as-json) | `--notify 'ntfy=https://ntfy.example.org#topic=servers'` |  | 2.41.0 |
| [Gotify](https://gotify.net/docs/pushmsg) | `--notify 'gotify=https://push.example.org'` | `ATALAYA_GOTIFY_KEY` | 3.2.0 |
| [Pushover](https://pushover.net/api) | `--notify 'pushover#user=uQiR...'` | `ATALAYA_PUSHOVER_KEY` |  |
| [E-mail](https://docs.python.org/3/library/smtplib.html) | `--notify 'email=smtp://mail.example.org:587#to=soc@example.org&from=atalaya@example.org&user=atalaya'` |  |  |
| [Any chat with webhooks](https://docs.mattermost.com/developer/webhooks-incoming.html) | `--notify 'https://chat.example.org/hook'` |  |  |

### Who is on call

| | How to write it | Secret | Tested with |
|---|---|---|---|
| [PagerDuty](https://developer.pagerduty.com/docs/send-alert-event) | `--notify 'pagerduty'` | `ATALAYA_PAGERDUTY_KEY` |  |
| [Opsgenie](https://docs.opsgenie.com/docs/alert-api) | `--notify 'opsgenie'` | `ATALAYA_OPSGENIE_KEY` |  |
| [Prometheus Alertmanager](https://github.com/prometheus/alertmanager/blob/main/api/v2/openapi.yaml) | `--notify 'alertmanager=https://alerts.example.org'` |  | 0.35.1 |
| [Squadcast](https://support.squadcast.com/integrations/incident-webhook-incident-webhook-api) | `--notify 'squadcast=https://api.squadcast.com/v2/incidents/api/...'` |  |  |
| [SIGNL4](https://docs.signl4.com/integrations/webhook/webhook.html) | `--notify 'signl4=https://connect.signl4.com/webhook/...'` |  |  |

### Where all the logs go

| | How to write it | Secret | Tested with |
|---|---|---|---|
| [Splunk](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/get-data-with-http-event-collector/format-events-for-http-event-collector) | `--notify 'splunk=https://splunk.example.org:8088#all'` | `ATALAYA_SPLUNK_KEY` | Vector 0.64.0, which speaks its protocol |
| [Elasticsearch](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-create) | `--notify 'elasticsearch=https://elastic.example.org:9200#all'` |  |  |
| [OpenSearch](https://docs.opensearch.org/latest/api-reference/document-apis/index-document/) | `--notify 'opensearch=https://search.example.org:9200#user=atalaya&all'` |  |  |
| [Grafana Loki](https://grafana.com/docs/loki/latest/reference/loki-http-api/#ingest-logs) | `--notify 'loki=https://loki.example.org#all'` |  | 3.7.11 |
| [Graylog](https://go2docs.graylog.org/current/getting_in_log_data/gelf.html) | `--notify 'graylog=https://graylog.example.org:12201#all'` |  |  |
| [Datadog](https://docs.datadoghq.com/api/latest/logs/) | `--notify 'datadog#all'` | `ATALAYA_DATADOG_KEY` |  |
| [New Relic](https://docs.newrelic.com/docs/logs/log-api/introduction-log-api/) | `--notify 'newrelic#all'` | `ATALAYA_NEWRELIC_KEY` |  |
| [Sumo Logic](https://help.sumologic.com/docs/send-data/hosted-collectors/http-source/logs-metrics/upload-logs/) | `--notify 'sumologic=https://collectors.sumologic.com/receiver/v1/http/...'` |  |  |
| [Better Stack](https://betterstack.com/docs/logs/ingesting-data/http/logs/) | `--notify 'betterstack=https://s123.betterstackdata.com#all'` | `ATALAYA_BETTERSTACK_KEY` |  |
| [Axiom](https://axiom.co/docs/restapi/ingest) | `--notify 'axiom=https://us-east-1.aws.edge.axiom.co#dataset=security&all'` | `ATALAYA_AXIOM_KEY` |  |
| [OpenTelemetry](https://opentelemetry.io/docs/specs/otlp/#otlphttp) | `--notify 'opentelemetry=https://collector.example.org:4318#all'` |  | Collector 0.167.0 |
| [Syslog, in CEF or JSON](https://datatracker.ietf.org/doc/html/rfc5424) (ArcSight, QRadar, Microsoft Sentinel, FortiSIEM, Wazuh, rsyslog, syslog-ng) | `--notify 'syslog=tls://siem.example.org:6514#all'` |  | rsyslog 8.2312.0 and Vector 0.64.0 |
| [Any program that receives JSON](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/) (n8n, Logstash, Fluent Bit, Vector) | `--notify 'json=https://flows.example.org/webhook/atalaya#all'` |  | Vector 0.64.0 |

### Cases and tasks

| | How to write it | Secret | Tested with |
|---|---|---|---|
| [TheHive](https://docs.strangebee.com/thehive/api-docs/) | `--notify 'thehive=https://thehive.example.org'` | `ATALAYA_THEHIVE_KEY` |  |
| [DFIR-IRIS](https://docs.dfir-iris.org/latest/_static/iris_api_reference_v2.0.1.html) | `--notify 'iris=https://iris.example.org#customer=1'` | `ATALAYA_IRIS_KEY` |  |
| [MISP](https://www.misp-project.org/openapi/) | `--notify 'misp=https://misp.example.org'` | `ATALAYA_MISP_KEY` |  |
| [GitHub issues](https://docs.github.com/en/rest/issues/issues#create-an-issue) | `--notify 'github=https://api.github.com/repos/you/alerts'` | `ATALAYA_GITHUB_KEY` |  |
| [GitLab issues](https://docs.gitlab.com/api/issues/#create-an-issue) | `--notify 'gitlab=https://gitlab.com#project=you/alerts'` | `ATALAYA_GITLAB_KEY` |  |
| [Jira](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issues/) | `--notify 'jira=https://you.atlassian.net#user=you@example.org&project=SEC'` | `ATALAYA_JIRA_KEY` |  |
| [Linear](https://linear.app/developers/graphql) | `--notify 'linear#team=9cfb482a-81e3-4154-b5b9-2c805e70a02d'` | `ATALAYA_LINEAR_KEY` |  |

## Where it blocks

```text
atalaya watch /var/log/nginx/access.log --allow allow.txt --block --wall nftables --wall cloudflare=ZONE
atalaya unblock 203.0.113.9 --wall nftables --wall cloudflare=ZONE
```

- Without `--wall` it uses nftables. With it, it uses only the ones you write, and it can be repeated.
- If one of them fails, the others still block, and the notice says which one failed.
- The blocks end on their own after the time they last. What Atalaya blocked is written in a file `.json` next to the list, or in the folder where it runs. `ATALAYA_STATE` chooses another folder.
- nginx, Apache, HAProxy, Caddy, Cloudflare and AWS only close the website. For who tries passwords on the server, add nftables or another firewall.

| | How to write it | Secret | Tested with |
|---|---|---|---|
| [nginx](https://nginx.org/en/docs/http/ngx_http_access_module.html) | `--wall 'nginx=/etc/nginx/conf.d/atalaya.conf'` |  | 1.24.0 |
| [Apache](https://httpd.apache.org/docs/2.4/howto/access.html) | `--wall 'apache=/etc/apache2/conf-enabled/atalaya.conf'` |  | 2.4.58 |
| [HAProxy](https://docs.haproxy.org/3.2/configuration.html) | `--wall 'haproxy=/etc/haproxy/atalaya.lst'` |  | 2.8.30 |
| [Caddy](https://caddyserver.com/docs/caddyfile/matchers) | `--wall 'caddy=/etc/caddy/atalaya.caddy'` |  | 2.11.9 |
| [ipset, for iptables](https://ipset.netfilter.org/ipset.man.html) | `--wall 'ipset'` |  | 7.19 |
| [ufw](https://manpages.ubuntu.com/manpages/noble/en/man8/ufw.8.html) | `--wall 'ufw'` |  | 0.36.2 |
| [firewalld](https://firewalld.org/documentation/man-pages/firewall-cmd.html) | `--wall 'firewalld'` |  | 2.1.1 |
| [Fail2ban](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1) | `--wall 'fail2ban=atalaya'` |  | 1.0.2 |
| [CrowdSec](https://docs.crowdsec.net/docs/cscli/cscli_decisions_add/) | `--wall 'crowdsec'` |  | 1.8.3 |
| [pf, on OpenBSD and FreeBSD](https://man.openbsd.org/pfctl) | `--wall 'pf=atalaya'` |  |  |
| [Windows Firewall](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-advfirewall) | `--wall 'windows'` |  |  |
| [Cloudflare](https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/methods/create/) | `--wall 'cloudflare=ZONE'` | `ATALAYA_CLOUDFLARE_KEY` |  |
| [AWS WAF](https://docs.aws.amazon.com/cli/latest/reference/wafv2/update-ip-set.html) | `--wall 'aws=NAME/ID#scope=REGIONAL&region=us-east-1'` |  |  |
| [OPNsense](https://docs.opnsense.org/development/api/core/firewall.html) | `--wall 'opnsense=https://firewall.example.org#alias=atalaya'` | `ATALAYA_OPNSENSE_KEY` |  |
| [A list for another firewall](https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/891236/external-blocklist-policy) (FortiGate, Palo Alto Networks, Check Point, pfSense, OPNsense) | `--wall 'list=/var/www/private/atalaya.txt'` |  |  |

- **AWS WAF.** NAME and ID are the ones of an IP set that a rule of yours blocks. It uses the aws command, with your credentials.
- **Caddy.** Put your site inside route { } and write this first in it: import /etc/caddy/atalaya.caddy
- **Cloudflare.** ZONE is the Zone ID of your site. The key needs the permission to edit the firewall of that zone.
- **CrowdSec.** Your CrowdSec shares the decision with all its blocking components.
- **Fail2ban.** The value is the name of one of your jails: it decides which ports are closed. Only IPv4: Fail2ban does not close whole networks of IPv6.
- **HAProxy.** Write this in your frontend: http-request deny if { src -f /etc/haproxy/atalaya.lst }
- **ipset, for iptables.** Add once: iptables -I INPUT -m set --match-set atalaya4 src -j DROP, and the same with ip6tables and atalaya6.
- **A list for another firewall.** One address per line. The firewall reads it from an address of yours, every few minutes.
- **OPNsense.** The alias is of the type External, and a rule of yours blocks it. The key is KEY:SECRET.
- **pf, on OpenBSD and FreeBSD.** Add to pf.conf: table <atalaya> persist, and block in quick from <atalaya>

## Assistants

Any assistant that supports MCP can read the alerts, and nothing else. This is the command for some of them:

```text
claude mcp add atalaya -- atalaya mcp --db /path/atalaya.db
codex mcp add atalaya -- atalaya mcp --db /path/atalaya.db
gemini mcp add atalaya atalaya mcp --db /path/atalaya.db
```

For Visual Studio Code, Cursor and others, the command is `atalaya` and its arguments are `mcp --db /path/atalaya.db`. We tested it with Claude Code 2.1.346 and with the MCP Inspector.

## Add another one

Copy the most similar file of [atalaya/connectors](../atalaya/connectors) and change it. `{message}`, `{source}`, `{server}`, `{severity}`, `{date}`, `{key}` and `{alert}` are replaced by what happened. Then run `python3 -m unittest discover -s tests`: it tests every file of that folder.
