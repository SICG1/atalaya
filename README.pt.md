<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="versão 0.8.0" src="https://img.shields.io/badge/versão-0.8.0-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="dependências nenhuma" src="https://img.shields.io/badge/dependências-nenhuma-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="idiomas 10" src="https://img.shields.io/badge/idiomas-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="regras 54" src="https://img.shields.io/badge/regras-54-ff7a5c"></a>
<a href="LICENSE"><img alt="licença MIT" src="https://img.shields.io/badge/licença-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="programa de falhas mural da fama" src="https://img.shields.io/badge/programa%20de%20falhas-mural%20da%20fama-b7770d"></a>
</p>

[English](README.md) | [Español](README.es.md) | **Português** | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya lê o registro do seu servidor web, reconhece ferramentas ofensivas como ARTEX, HexStrike, sqlmap ou Nuclei e pode bloqueá-las com nftables. É um programa pequeno em Python, sem dependências. Cada decisão explica o motivo.

![O que Atalaya lê, como decide e o que faz](docs/img/flow.pt.svg)

## Experimente com um registro que você já tem

Precisa de Python 3.11 ou mais recente. Isto só lê. Aceita o formato *combined*, padrão do nginx e do Apache, também em arquivos `.gz`.

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## Escolha o idioma

Atalaya usa o idioma do sistema. Para escolher outro, troque `es` pelo código desejado: `de`, `en`, `es`, `fr`, `it`, `ja`, `ko`, `pt`, `ru` ou `zh`.

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## Acompanhe um registro ao vivo

Só observa. Deixe assim alguns dias e revise o que teria sido bloqueado.

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## Abra o painel

O primeiro comando mostra um endereço com uma chave de acesso: abra-o no navegador. O segundo permite abrir, do seu computador, o painel de um servidor. Há uma vista para quem analisa, para quem investiga, para a chefia e para a administração.

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## Bloqueie

Escreva os seus próprios endereços em `allow.txt`, um por linha: escritório, monitoramento e testadores autorizados. Depois, no Linux e como root:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## Relatórios, avisos e bloqueio dentro do nginx

`--html` grava um relatório para o navegador. `--known` lê uma lista de atacantes, um endereço por linha. `--notify` avisa um chat a cada bloqueio. `--nginx` bloqueia dentro do nginx e funciona atrás de um proxy, se o nginx conhecer o endereço real.

Atalaya lê 19 tipos de registro, avisa 40 lugares e bloqueia em 16: Slack, Teams, Telegram, Splunk, Elasticsearch, Jira, Apache, Cloudflare, ufw e outros. Veja-os com `atalaya connectors` e na [lista de conectores](docs/connectors.md), em inglês, que diz quais foram testados com o serviço real.

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## Vigie também o servidor

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Quem entra.** Indique `/var/log/auth.log`, ou `journal:` onde esse arquivo não existir. Bloqueia quem erra 8 senhas em dez minutos ou 20 em um dia, também na porta 22, e sempre avisa quando alguém entra depois de muitas falhas. Antes, coloque o seu endereço no arquivo de permitidos.
- **Contas e arquivos.** Avisa sobre contas e administradores novos. `--files` verifica uma pasta a cada minuto.
- **Programas.** `--programs` consulta uma vez por dia as falhas conhecidas. Funciona no Debian e no Ubuntu e envia nomes e versões dos programas para osv.dev.
- **Outros servidores.** `ssh://servidor/caminho` lê um registro por SSH, sem instalar nada. Só vigia, não bloqueia.

Para vigiar a rede inteira, Atalaya decide com o que o [Suricata](https://suricata.io) vê em cada pacote: computadores infectados, ataques internos e ataques por qualquer protocolo. Veja o [guia da rede](docs/network.md), em inglês.

## Pergunte ao seu assistente

Qualquer assistente com MCP lê os alertas e responde perguntas como: alguém entrou no servidor esta noite? Adicione a ele um dos dois últimos comandos como servidor MCP:

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

O segundo comando usa o painel deste computador e o terceiro, o de um servidor por SSH. O assistente só pode ler: não bloqueia, não fecha alertas e não muda a base. As páginas e os nomes que ele lê foram escritos por atacantes, por isso confira antes de agir. O que ele lê é enviado à empresa que oferece o assistente.

## Quando bloqueia

1. Uma ferramenta diz o próprio nome ou esconde um ataque nele.
2. Em dez minutos chegam dois tipos diferentes de sinal, em requisições separadas, e um deles é um ataque.
3. Alguém procura segredos, painéis de vários produtos e muitas páginas que não existem.
4. Uma ferramenta que não é um navegador pede em um minuto 20 páginas diferentes que não existem, sem vir de nenhum link.
5. Uma ferramenta que não é um navegador erra a senha 30 vezes em um minuto.

Também conhece a página de 38.400 falhas publicadas (CVE): o alerta diz o número da falha e se os atacantes a usam agora.

## Comparação

| | Ferramentas ofensivas bloqueadas | Sessões do ARTEX bloqueadas | Endereços bloqueados em tráfego normal |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Os mesmos registros e as regras de fábrica de cada programa, em 31 de dezembro de 2026. A tabela com outros doze projetos está na [guia em inglês](README.md#how-it-compares).

## Limites

O bloqueio dura uma hora e aumenta a cada repetição, até um dia, com no máximo 20 por hora. Atrás de um proxy ou CDN, bloqueie com `--nginx`. Atalaya não vê o conteúdo das requisições e um atacante paciente pode passar. É mais uma camada: não substitui as atualizações. Detalhes na [guia em inglês](README.md).

**Encontrou uma falha em Atalaya?** Informe em particular e apareça no [mural da fama](HALL_OF_FAME.md). As regras estão em [SECURITY.md](SECURITY.md).

Use em servidores próprios ou que você tenha permissão de proteger. [Licença MIT](LICENSE). Correções desta tradução são bem-vindas: [CONTRIBUTING.md](CONTRIBUTING.md).
