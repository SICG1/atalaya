# Atalaya

[English](README.md) | **Español** | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Atalaya lee el registro de su servidor web, reconoce herramientas ofensivas como ARTEX, HexStrike, sqlmap o Nuclei, y puede bloquearlas con nftables. Es un programa pequeño en Python, sin dependencias.

Muchas herramientas ya no dicen su nombre: Nuclei, Nikto y dirsearch se presentan como un navegador normal. Atalaya mira también lo que hacen, y cada decisión explica su motivo.

## Pruébela con un registro que ya tenga

Necesita Python 3.11 o superior. Esto solo lee:

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

Lee el formato *combined*, el que traen nginx y Apache de fábrica, también en archivos `.gz`.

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

**Detrás de un proxy o una CDN**, configure primero la dirección real del cliente en su servidor web. nftables no puede bloquear a un cliente que llega a través de un proxy; en ese caso use `watch` sin `--block`.

## Cuándo bloquea

1. Una herramienta dice su nombre o esconde un ataque en él. Basta una petición.
2. En diez minutos llegan dos tipos distintos de señal, en peticiones separadas, y una es un ataque. Por ejemplo: buscar `/.env` e intentar una inyección SQL.
3. Alguien busca secretos, paneles de administración de varios productos y muchas páginas que no existen. Eso es un diccionario de páginas ocultas.

Un solo enlace falso, o la conducta sola, nunca bloquean. Pedir muchas páginas que no existen prueba que hay automatización, no un ataque: los buscadores también lo hacen.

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

**Otros doce proyectos, función por función.** ✅ sí, 🟡 en parte o con otro producto, — no lo encontramos en su documentación.

| Proyecto | Conoce a ARTEX | Mira la conducta | Lee el registro que ya tiene | Bloquea en su servidor | Puede partir observando | El bloqueo caduca | Idiomas | Qué necesita |
|---|---|---|---|---|---|---|---|---|
| **Atalaya** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **10** | **Python; nftables para bloquear** |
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

**Cuándo conviene otro.** Atalaya lee un registro, así que actúa después de que llegó la petición. Para revisar el contenido de una petición antes de que llegue al sitio, use OWASP CRS. Para compartir las direcciones de atacantes con miles de servidores, o proteger más que un sitio web, use CrowdSec. Para cubrir además Wazuh, Splunk o la nube, use ai-defence-kit. Cualquiera puede usarse junto a Atalaya; no los hemos probado en conjunto.

## Qué medimos

| Prueba | Resultado |
|---|---|
| Ocho herramientas reales contra un sitio de prueba, una corrida breve cada una | Todas bloqueadas. Cinco en la primera petición, Nuclei en la 5, dirsearch en la 17 y Nikto en la 37 |
| 10.000 peticiones reales a un sitio público (2015) | 0 bloqueos y 1 aviso |
| 237.184 peticiones reales a otro sitio público (2017 a 2022) | 112 bloqueos. Los leímos todos y cada uno sondeaba o atacaba. Se repite con `tests/real_traffic.py` |
| nftables, IPv4 e IPv6, en una red aislada | El atacante quedó fuera, sus vecinos no, y el desbloqueo funcionó |

**Límites de estas cifras.** La mitad del segundo sitio se usó para ajustar las reglas. La otra mitad se mantuvo aparte y, después de mirarla, hicimos más estricto el criterio de bloqueo. Ambos sitios son pequeños y técnicos, así que mida en el suyo antes de bloquear. No contamos los ataques que pasaron inadvertidos. Las sesiones de ARTEX salen de nuestra propia instalación y no son públicas, porque contienen direcciones de los sitios probados. Parte de los nombres de nuestras reglas también sale de esa instalación: sin esas reglas, Atalaya bloquea 12 de las 19.

**Qué no puede ver.** El registro de acceso no trae el contenido de la petición y casi ninguna cabecera. Una página maliciosa podría hacer que el navegador de un visitante envíe varias peticiones dañinas, y ese visitante quedaría bloqueado una hora. Un atacante con muchas direcciones puede agotar el límite por hora. Si usted aumentó el límite de 8 KB que nginx y Apache ponen a cada línea o cabecera, el centro de las más largas no se revisa. Con Docker, el tráfico hacia los puertos publicados puede no pasar por la cadena que usa Atalaya. Un atacante paciente, que cambia de dirección y parece un navegador, puede pasar. Atalaya es una capa más; no reemplaza las actualizaciones ni un cortafuegos de aplicaciones web.

## Ayude a mejorarla

Son bienvenidas las reglas nuevas, las falsas alarmas y las correcciones: vea [CONTRIBUTING.md](CONTRIBUTING.md). Una versión nueva solo se publica si no detecta más tarde ni da más falsas alarmas que la anterior. Los reconocimientos están en [CREDITS.md](CREDITS.md).

Úsela en servidores propios o que tenga permiso de proteger. [Licencia MIT](LICENSE).
