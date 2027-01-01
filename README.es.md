<p align="center"><img src="docs/img/banner.svg" alt="Atalaya" width="100%"></p>

<p align="center">
<a href="CHANGELOG.md"><img alt="versión 0.8.1" src="https://img.shields.io/badge/versión-0.8.1-3f9c97"></a>
<a href="pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB"></a>
<a href="pyproject.toml"><img alt="dependencias ninguna" src="https://img.shields.io/badge/dependencias-ninguna-3f9c97"></a>
<a href="CONTRIBUTING.md"><img alt="idiomas 10" src="https://img.shields.io/badge/idiomas-10-3f9c97"></a>
<a href="atalaya/rules"><img alt="reglas 54" src="https://img.shields.io/badge/reglas-54-ff7a5c"></a>
<a href="LICENSE"><img alt="licencia MIT" src="https://img.shields.io/badge/licencia-MIT-3f9c97"></a>
<a href="SECURITY.md"><img alt="programa de fallas muro de la fama" src="https://img.shields.io/badge/programa%20de%20fallas-muro%20de%20la%20fama-b7770d"></a>
</p>

[English](README.md) | **Español** | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya lee el registro de su servidor web, reconoce herramientas ofensivas como ARTEX, HexStrike, sqlmap o Nuclei, y puede bloquearlas con nftables. También vigila el propio servidor: quién entra, qué archivos cambian y qué programas tienen fallas conocidas. Es un programa pequeño en Python, sin dependencias.

Muchas herramientas ya no dicen su nombre: Nuclei, Nikto y dirsearch se presentan como un navegador normal. Atalaya mira también lo que hacen, y cada decisión explica su motivo.

![Qué lee Atalaya, cómo decide y qué hace](docs/img/flow.es.svg)

## Por qué Atalaya

- **Distingue herramientas de personas.** Notó 26 de 30 herramientas ofensivas, y en el tráfico de 1.753 direcciones normales dio un solo aviso.
- **Es rápida.** 26 milisegundos desde el ataque hasta el bloqueo, medidos con un nginx real.
- **Se explica.** Cada decisión muestra la regla, la evidencia y su número en MITRE ATT&CK.
- **Empieza en un minuto.** Un comando, nada que configurar, sin dependencias, y solo observa hasta que usted diga otra cosa.
- **Sus datos se quedan con usted.** Sin cuenta, sin nube y sin telemetría. Por sí sola, únicamente consulta su DNS sobre los buscadores; [lo demás lo activa usted](#qué-medimos).

## Funciona con

Lee 19 tipos de registro, avisa a 40 lugares y bloquea en 16, varios a la vez. Cada conector es un archivo corto, así que agregar otro no exige programar.

| | |
|---|---|
| **Lee** | nginx, Apache, Caddy, Traefik, HAProxy, IIS, Nginx Proxy Manager, Cloudflare, AWS, Google Cloud, Azure, Akamai, Vercel, Istio, Kong, Suricata, Zeek |
| **Desde** | Archivos, otros servidores por SSH, Docker, Podman, Kubernetes, CloudWatch, el journal de Linux |
| **Avisa a chats y teléfonos** | Slack, Discord, Microsoft Teams, Google Chat, Telegram, Mattermost, Rocket.Chat, Matrix, Zulip, LINE, ntfy, Gotify, Pushover, correo |
| **Avisa a quien está de turno** | PagerDuty, Opsgenie, Alertmanager, Squadcast, SIGNL4 |
| **Avisa a su SIEM** | Splunk, Elasticsearch, OpenSearch, Loki, Graylog, Datadog, New Relic, Sumo Logic, Better Stack, Axiom, OpenTelemetry, y por syslog QRadar, ArcSight, Microsoft Sentinel, FortiSIEM y Wazuh |
| **Abre casos** | TheHive, DFIR-IRIS, MISP, Jira, GitHub, GitLab, Linear |
| **Bloquea en** | nftables, nginx, Apache, HAProxy, Caddy, ipset, ufw, firewalld, Fail2ban, CrowdSec, pf, Firewall de Windows, Cloudflare, AWS WAF, OPNsense, y una lista que pueden leer FortiGate, Palo Alto Networks, Check Point y pfSense |
| **Responde** | Cualquier asistente con MCP |

No todos se probaron con el servicio real. [docs/connectors.md](docs/connectors.md), en inglés, dice cuáles sí y cómo se escribe cada uno.

## Pruébela con un registro que ya tenga

Necesita Python 3.11 o superior. Esto solo lee:

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

Lee el formato *combined*, el que traen nginx y Apache de fábrica, y los registros JSON de Caddy, Traefik y nginx. También abre archivos `.gz`.

## Elija su idioma

Atalaya habla diez idiomas: alemán, inglés, español, francés, italiano, japonés, coreano, portugués, ruso y chino. Toma el idioma de su sistema. Para elegir otro, use `--lang` o la variable `ATALAYA_LANG`:

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

Los números de regla y las acciones son iguales en todos los idiomas. Para agregar o corregir un idioma basta editar un archivo: vea [CONTRIBUTING.md](CONTRIBUTING.md).

## Vigile un registro en vivo

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

Vigilar solo observa. Cada aviso es una línea en formato JSON. Déjela así unos días y revise qué habría bloqueado.

## Abra el panel

![El panel: el tráfico del día con cada ataque encima, las alertas por revisar y una de ellas abierta](docs/panel.es.png)

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

La primera orden muestra una dirección con una clave de acceso. Ábrala en el navegador. El panel solo atiende en el computador donde corre; la segunda orden permite abrir desde el suyo el panel de un servidor.

Una vista para cada persona del equipo:

- **Analista:** las alertas por revisar, qué pidió cada dirección y botones para tomar, cerrar, anotar o bloquear. Todo funciona con el teclado.
- **Investigador:** busca por dirección, página, programa, herramienta o regla, y exporta a una planilla.
- **Jefatura:** cuántos ataques hubo, cuánto tarda el equipo y cuántas fueron falsas alarmas.
- **Administración:** los registros que lee, quién está bloqueado y cómo se comporta cada regla.

Parte solo observando. Agregue `--allow` y `--block` para bloquear, como se explica más abajo. Las alertas se guardan 90 días en `atalaya.db`. El nombre de cada persona no se verifica: quien tenga la clave puede escribir cualquiera.

## Bloquee

Escriba sus direcciones en un archivo, una por línea: su oficina, su monitoreo y quien haga pruebas autorizadas. Después, en Linux y como administrador:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

- Usa su propia tabla de nftables y no toca nada más.
- El bloqueo dura una hora y crece con cada repetición, hasta un día.
- Se detiene en 20 bloqueos por hora, contados desde que arranca, para que un error no deje fuera a todo el sitio.
- El puerto 22 queda siempre abierto. Si administra el servidor por otro puerto, anote su dirección en el archivo.
- Una dirección que usted libera a mano tiene diez minutos de gracia antes de poder ser bloqueada otra vez.
- Nunca bloquea direcciones privadas, porque suelen ser un proxy o un balanceador. Anote en el archivo las direcciones públicas de su proxy o CDN.

**Detrás de un proxy o una CDN**, configure primero la dirección real del cliente en su servidor web. nftables no puede bloquear a un cliente que llega a través de un proxy; en ese caso use `--nginx`, que se explica a continuación.

## Informes, avisos y bloqueo dentro de nginx

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

- `--html` escribe una página que se abre en cualquier navegador. No carga nada de afuera.
- `--known` lee una lista de atacantes, con una dirección o red por línea. Una dirección de la lista se bloquea en su primer ataque. Estar en la lista no basta.
- `--notify` envía cada bloqueo a un chat, a un SIEM o a un sistema de casos, y se puede repetir. Sin `--block`, avisa de lo que habría bloqueado. Ejecute `atalaya connectors` para verlos todos.
- `--wall` bloquea en otro lugar: Apache, Cloudflare, ufw y otros. También se puede repetir.
- `--nginx ARCHIVO` es lo mismo que `--wall nginx=ARCHIVO`: escribe los bloqueos en un archivo y recarga nginx. Funciona detrás de un proxy si nginx conoce la dirección real (`real_ip`). Si nginx rechaza el archivo, Atalaya lo deshace. nginx no revisa los bloqueos en un `location` que solo usa `return`.
- Para dejarla funcionando, use el ejemplo de [docs/atalaya.service](docs/atalaya.service).

## Vigile también el servidor

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **Quién entra.** Indíquele `/var/log/auth.log`, o `journal:` donde no exista ese archivo. Bloquea a quien falla 8 claves en diez minutos o 20 en un día, también en el puerto 22. Siempre avisa cuando alguien entra después de muchos intentos fallidos. Antes, ponga su propia dirección en el archivo de permitidas.
- **Cuentas.** Avisa de cuentas nuevas, de nuevos administradores y de claves de administrador fallidas.
- **Archivos.** `--files` revisa una carpeta cada minuto y dice qué se agregó, cambió o borró. Da la alarma si aparece un programa donde los visitantes suben archivos. Para excluir archivos, use `--ignore '*.log'`.
- **Programas.** `--programs` consulta una vez al día qué programas instalados tienen fallas conocidas, cuáles tienen una actualización lista y cuáles están usando los atacantes. Funciona en Debian y Ubuntu. Envía los nombres y versiones de sus programas a osv.dev.
- **Otros servidores.** `ssh://servidor/ruta` lee un registro por SSH, con sus propias llaves. Allá no se instala nada. Solo vigila: para bloquear, ejecute Atalaya en ese servidor.
- Cada señal lleva su número en MITRE ATT&CK.

Límites: no se ve un archivo que aparece y desaparece dentro del mismo minuto, y quien ya es root puede engañar a cualquier programa de ese servidor. Ejecútelo como root para leer esos registros.

## Vigile toda la red

```text
python3 -m atalaya watch network:
```

Atalaya lee lo que [Suricata](https://suricata.io) ve en cada paquete, y decide con eso. Así nota también los equipos suyos que se comportan como si tuvieran un programa malicioso, los que atacan a otros, y los ataques por cualquier protocolo o en el cuerpo de una petición. Puede bloquear para todo lo que está detrás del equipo donde funciona. [Cómo instalarlo, y cómo detener un ataque antes de que llegue](docs/network.md), en inglés.

## Pregúntele a su asistente

Cualquier asistente con MCP lee las alertas y responde preguntas como: ¿alguien entró al servidor anoche? Agréguele uno de los dos últimos comandos como servidor MCP:

```bash
pipx install git+https://github.com/SICG1/atalaya
atalaya mcp --db /path/to/atalaya.db
ssh you@your-server atalaya mcp --db /opt/atalaya/atalaya.db
```

El segundo comando usa el panel de este computador y el tercero, el de un servidor mediante SSH. El asistente solo puede leer: no bloquea, no cierra alertas ni cambia la base de datos. Dos cosas que debe saber:

- Las páginas y los nombres que lee fueron escritos por atacantes. Atalaya se lo advierte al asistente, pero compruebe antes de actuar.
- Lo que lee se envía a la empresa que ofrece el asistente.

## Cuándo bloquea

1. Una herramienta dice su nombre, esconde un ataque en él o finge ser un navegador que no existe. Basta una petición.
2. En diez minutos llegan dos tipos distintos de señal, en peticiones separadas, y una es un ataque. Por ejemplo: buscar `/.env` e intentar una inyección SQL.
3. Alguien busca secretos, paneles de administración de varios productos y muchas páginas que no existen. Eso es un diccionario de páginas ocultas.
4. Alguien pide 20 páginas distintas que no existen en un minuto, sin venir de ningún enlace. No cuentan las imágenes, las páginas numeradas, los buscadores ni los navegadores.
5. Alguien falla 30 veces en un minuto en una página de acceso. Sirve si su sitio responde 401 o 403. Aquí tampoco cuentan los navegadores.
6. Un programa que no es un navegador repite 20 ataques distintos en un minuto.
7. Un programa que no es un navegador intenta fallas publicadas de tres productos distintos en diez minutos, y su sitio no tiene ninguno.

Las reglas 4 a 7 dejan fuera a quien dice ser un navegador, porque una página ajena puede hacer que el navegador de un visitante envíe esas peticiones. A un atacante que finge ser un navegador solo lo bloquean las tres primeras.

Un solo enlace falso nunca bloquea. Pedir despacio páginas que no existen tampoco: los buscadores también lo hacen.

**38.400 fallas publicadas.** Atalaya conoce la página de cada una, tomada de su descripción oficial en la base nacional de vulnerabilidades de Estados Unidos (CVE). Cuando alguien intenta una, la alerta da su número y dice si los atacantes la usan ahora, según CISA. Incluye 5.700 complementos de WordPress. Dos límites:

- Cuenta como señal cuando su sitio no tiene esa página, o cuando la petición lleva además un ataque. Si usted sí tiene ese programa, las visitas normales no avisan nada.
- Varias fallas pueden compartir una página. El número dice qué fallas tiene esa página, no cuál tenía en mente el atacante.

Para traer las más nuevas: `python tools/flaws.py CARPETA`.

**Equipos Fortinet.** Los atacantes prueban sus fallas publicadas contra cualquier sitio. Atalaya reconoce las direcciones web de diez de ellas, desde CVE-2018-13379 hasta CVE-2026-142383, como una señal de ataque. Esto no corrige un equipo Fortinet: instale las actualizaciones del fabricante.

ARTEX puede marcar las pruebas autorizadas como `ARTEX-Assessment/1.0`. Atalaya solo avisa de esa marca, porque cualquiera puede copiarla.

## Comparación con otras soluciones

**Los mismos registros, cuatro programas, cada uno con las reglas que trae.** Medido el 31 de diciembre de 2026.

| | Herramientas ofensivas bloqueadas | Sesiones de ARTEX bloqueadas | Direcciones bloqueadas en tráfico normal |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

Atalaya fue el único que no bloqueó a nadie en el tráfico normal. De las cinco direcciones que bloqueó CrowdSec, cuatro eran rastreadores y una buscaba páginas de administración. El bloqueador de bots rechaza muchos rastreadores a propósito. Cómo medimos, y qué no dicen las cifras: [docs/comparison.md](docs/comparison.md).

**Junto a Wazuh.** Wazuh 4.14.12, una instalación nueva con las reglas que trae, leyendo los mismos registros en el mismo equipo.

| | Atalaya | Wazuh 4.14.12 |
|---|---|---|
| Herramientas ofensivas advertidas, de 30 | **26** | 22 |
| Sesiones de ARTEX advertidas, de 19 | **19** | 16 |
| Tráfico normal, 1.753 direcciones | **1 aviso** | 165 alertas sobre 61 direcciones |
| Del ataque al aviso, caso mediano | **18 ms** | 1.628 ms; 647 ms después de ajustarlo |
| Del ataque a la respuesta, caso mediano | **12 ms** | 1.084 ms; 101 ms después de ajustarlo |

Wazuh abarca mucho más: Windows y macOS, decenas de tipos de registro, revisión de configuraciones e informes de cumplimiento. Atalaya no lo reemplaza. Elegimos parte de nuestras reglas mirando algunos de estos registros, así que las dos primeras filas nos favorecen. [Cómo medimos](docs/comparison.md#next-to-wazuh).

**Junto a Suricata.** Suricata 8.0.9 con sus 53.338 reglas abiertas, recibiendo las mismas peticiones como tráfico de red.

| | Atalaya | Suricata 8.0.9 |
|---|---|---|
| Herramientas ofensivas advertidas, de 30 | **26** | 23 |
| Tráfico normal, 1.753 direcciones | **1 aviso** | 166 alertas sobre 39 direcciones |
| Memoria | **36 MB** | 604 MB |
| Ataques dentro de HTTPS | **sí**, lee el registro | solo si otro equipo los descifra |
| Protocolos | web y SSH | **decenas** |

Suricata vigila toda la red y decenas de protocolos. Se complementan: [con sus ojos](docs/network.md), Atalaya también vigila toda la red. [La tabla detallada](docs/comparison.md#next-to-suricata), en inglés.

<details>
<summary><b>Otros doce proyectos, función por función</b></summary>

✅ sí, 🟡 en parte o con otro producto, — no lo encontramos en su documentación.

| Proyecto | Conoce a ARTEX | Mira la conducta | Lee el registro que ya tiene | Bloquea en su servidor | Puede partir observando | El bloqueo caduca | Idiomas | Qué necesita |
|---|---|---|---|---|---|---|---|---|
| **Atalaya** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **10** | **Python; nftables o nginx para bloquear** |
| [ai-defence-kit](https://github.com/giorgipirveli/ai-defence-kit) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1 | nginx y Fail2ban |
| [Hlín](https://github.com/kelkalot/hlin) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1 | nginx; Zeek para su sensor |
| [AgentMirage](https://github.com/L4zyK0ala/AgentMirage) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 2 | Su sensor delante del sitio |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ | 1 | Un servicio y un componente que bloquea |
| [Stop Artex Against](https://github.com/JoasASantos/Stop-Artex-Against) | ✅ | ✅ | ✅ | 🟡 | ✅ | ✅ | 1 | Cambios en el servidor web |
| [artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) | ✅ | ✅ | ✅ | 🟡 | ✅ | ✅ | 1 | Un SIEM, un WAF o un cortafuegos en la nube |
| [artex-defense-playbook](https://github.com/mytrashcan/artex-defense-playbook) | ✅ | ✅ | ✅ | ✅ | — | 🟡 | 1 | Código dentro de su aplicación |
| [AgentCapture](https://github.com/Tcotl/AgentCapture) | ✅ | ✅ | — | 🟡 | — | ✅ | 2 | Una plataforma de señuelos |
| [aipt-detections](https://github.com/theori-io/aipt-detections) | ✅ | ✅ | — | 🟡 | ✅ | — | 2 | ModSecurity, Suricata o un SIEM |
| [Fail2ban](https://github.com/fail2ban/fail2ban) | — | 🟡 | ✅ | ✅ | — | ✅ | 1 | Un servicio |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) | — | 🟡 | — | ✅ | 🟡 | — | 1 | Un cortafuegos de aplicaciones web |
| [nginx Ultimate Bad Bot Blocker](https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker) | — | — | — | ✅ | — | — | 1 | nginx |

</details>

<details>
<summary><b>Productos de pago, según lo que publican</b></summary>

No tenemos sus licencias, así que esta tabla compara documentación, no resultados. Leída el 31 de diciembre de 2026.

| Producto | Dónde trabaja | Revisa el contenido de las peticiones | Trata los bots | Usa ataques vistos en otros sitios | Avisos o informes | Puede estar en sus servidores | Precio publicado |
|---|---|---|---|---|---|---|---|
| **Atalaya** | Su servidor, leyendo el registro | — | 🟡 | 🟡 listas que usted le da | ✅ | ✅ | **Gratis, código abierto** |
| [Cloudflare](https://www.cloudflare.com/plans/) | Su propia nube, delante del sitio | ✅ | ✅ | ✅ | ✅ | — | Plan gratuito; Pro US$20 al mes, con pago anual |
| [AWS WAF](https://aws.amazon.com/waf/pricing/) | Su propia nube, delante del sitio | ✅ | ✅ | ✅ | ✅ | — | US$5 al mes, US$1 por regla y US$0,60 por millón de peticiones; cambia el 1 de febrero de 2027 |
| [Azure WAF](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/ag-overview) | Su propia nube, delante del sitio | ✅ | ✅ | ✅ | ✅ | — | Por hora, según la región |
| [Google Cloud Armor](https://cloud.google.com/armor/pricing) | Su propia nube, delante del sitio | ✅ | ✅ | ✅ | ✅ | — | Desde US$0,60 por millón de peticiones, más políticas y reglas |
| [Akamai App & API Protector](https://www.akamai.com/products/app-and-api-protector) | Su nube o los servidores de usted | ✅ | ✅ | ✅ | ✅ | ✅ | No publicado |
| [Fastly Next-Gen WAF](https://docs.fastly.com/products/fastly-next-gen-waf) | Su nube o los servidores de usted | ✅ | ✅ | ✅ | ✅ | ✅ | No publicado |
| [Imperva WAF](https://www.imperva.com/products/web-application-firewall-waf/) | Su nube o los servidores de usted | ✅ | ✅ | ✅ | ✅ | ✅ | No publicado |
| [Fortinet FortiWeb](https://www.fortinet.com/products/web-application-firewall/fortiweb) | Equipo físico, máquina virtual o nube | ✅ | ✅ | ✅ | ✅ | ✅ | No publicado |
| [Check Point WAF](https://www.checkpoint.com/cloudguard/appsec/) | Su nube o los servidores de usted | ✅ | ✅ | ✅ | ✅ | ✅ | No publicado |
| [DataDome](https://datadome.co/products/bot-protection/) | Su nube o los servidores de usted | 🟡 | ✅ | — | ✅ | 🟡 | Desde US$3.830 al mes |
| [CrowdStrike Falcon](https://www.crowdstrike.com/en-us/pricing/) | Un agente en cada computador | — | — | ✅ | ✅ | 🟡 | Desde US$7,99 por equipo al mes |
| [CrowdSec](https://www.crowdsec.net/pricing) | Su servidor, con una consola opcional | ✅ | ✅ | ✅ | ✅ | ✅ | Motor gratuito; listas de pago desde US$1.900 al mes |

Estos productos hacen cosas que Atalaya no hace: detienen una petición antes de que llegue, revisan su contenido o absorben una avalancha de tráfico. Atalaya no cuesta nada, deja el tráfico en su servidor y explica cada decisión. CrowdStrike Falcon protege computadores, no sitios web; es un complemento y no una alternativa.

</details>

**Cuándo conviene otro.** Atalaya lee un registro, así que actúa después de que llegó la petición. Para revisar el contenido de una petición antes de que llegue al sitio, use OWASP CRS. Para compartir las direcciones de atacantes con miles de servidores, o proteger más que un sitio web, use CrowdSec. Para cubrir además Wazuh, Splunk o la nube, use ai-defence-kit. Cualquiera puede usarse junto a Atalaya; no los hemos probado en conjunto.

## Qué medimos

| Prueba | Resultado |
|---|---|
| Ocho herramientas reales contra un sitio de prueba, una corrida breve cada una | Todas bloqueadas. Seis en la primera petición, dirsearch en la 17 y Nikto en la 37 |
| 10.000 peticiones reales a un sitio público (2015) | 0 bloqueos y 1 aviso |
| 237.184 peticiones reales a otro sitio público (2017 a 2022) | 179 bloqueos. Los leímos todos y cada uno sondeaba o atacaba. Se repite con `tests/real_traffic.py` |
| nginx 1.24 detrás de un proxy, con `--nginx` | Cuatro atacantes recibieron 403, el visitante siguió viendo la página y el desbloqueo funcionó |
| 30 herramientas ofensivas contra un servidor local, una corrida de cada una con listas pequeñas | 22 bloqueadas, 4 con aviso (Arjun, Dalfox, dirsearch y un escáner de Metasploit) y 4 que no se distinguen de un visitante, porque solo hicieron de una a tres peticiones normales (EyeWitness, GoSpider, hakrawler y katana) |
| Del ataque al bloqueo, con nginx | 26 milisegundos en el caso mediano y 34 en el peor de veinte |
| Hydra con 60 claves contra un servidor SSH real, la correcta en el lugar 45 | Bloqueado tras 8, nadie entró y un vecino siguió conectándose. Solo observando, una lista más corta logró entrar y Atalaya lo dijo |
| Archivos, en un servidor real: 1.605 en `/etc` | 0,2 segundos la primera vez y 0,01 las siguientes |
| nftables, IPv4 e IPv6, en una red aislada | El atacante quedó fuera, sus vecinos no, y el desbloqueo funcionó |

**Límites de estas cifras.** La mitad del segundo sitio se usó para ajustar las reglas. La otra mitad se mantuvo aparte y, después de mirarla, hicimos más estricto el criterio de bloqueo. La regla de las 20 páginas se eligió mirando ambas mitades. Ambos sitios son pequeños y técnicos, así que mida en el suyo antes de bloquear. No contamos los ataques que pasaron inadvertidos. Las sesiones de ARTEX salen de nuestra propia instalación y no son públicas, porque contienen direcciones de los sitios probados. Parte de los nombres de nuestras reglas también sale de esa instalación: sin esas reglas, Atalaya bloquea 12 de las 19.

**Qué consulta afuera.** Cuando un programa dice ser Google, Bing, Apple, Yandex o Baidu, `watch` y `panel` preguntan a su DNS si esa dirección les pertenece. Nada más sale de su servidor, salvo que usted active `--notify` o `--programs`, o conecte un asistente.

**Qué no puede ver.** El registro de acceso no trae el contenido de la petición y casi ninguna cabecera. Una página maliciosa podría hacer que el navegador de un visitante envíe varias peticiones dañinas, y ese visitante quedaría bloqueado una hora. Un atacante con muchas direcciones puede agotar el límite por hora. Si usted aumentó el límite de 8 KB que nginx y Apache ponen a cada línea o cabecera, el centro de las más largas no se revisa. Con Docker, el tráfico hacia los puertos publicados puede no pasar por la cadena que usa Atalaya. Un atacante paciente, que cambia de dirección y parece un navegador, puede pasar. Atalaya es una capa más; no reemplaza las actualizaciones ni un cortafuegos de aplicaciones web.

## ¿Encontró una falla en Atalaya?

Infórmela en privado y entre al [muro de la fama](HALL_OF_FAME.md). Qué cuenta, las reglas y lo que recibe están en [SECURITY.md](SECURITY.md#seguridad-y-programa-de-fallas).

## Versiones

La versión actual es **0.8.1**. Los cambios de cada una están en [CHANGELOG.md](CHANGELOG.md). Una versión nueva solo se publica si no detecta más tarde ni da más falsas alarmas que la anterior.

## Cómo está hecha

| Parte | Lenguaje |
|---|---|
| Motor, 3.000 líneas | Python, solo con su biblioteca estándar |
| Panel | JavaScript, HTML y CSS, sin frameworks |
| 54 reglas y 10 idiomas | TOML, un archivo cada uno |
| 38.400 fallas publicadas | Una tabla, [flaws.tsv](atalaya/flaws.tsv) |
| Alertas | SQLite |

## Cómo citarla y fuentes

Para citar Atalaya, use el botón **Cite this repository** o [CITATION.cff](CITATION.cff). Se apoya en estas fuentes públicas:

- [MITRE ATT&CK](https://attack.mitre.org/), los números de las técnicas.
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), las fallas que usan los atacantes.
- [OSV](https://osv.dev/), las fallas conocidas de cada programa.
- [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28), la conexión con los asistentes.

## Ayude a mejorarla

Las reglas nuevas, las falsas alarmas y las correcciones son bienvenidas: vea [CONTRIBUTING.md](CONTRIBUTING.md). Los reconocimientos están en [CREDITS.md](CREDITS.md).

Úsela en servidores propios o que tenga permiso de proteger. [Licencia MIT](LICENSE).
