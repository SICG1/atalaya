# Atalaya

[English](README.md)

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

## Vigile un registro en vivo

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

Vigilar solo observa. Cada aviso es una línea en formato JSON. Déjela así unos días y revise qué habría bloqueado.

## Bloquee

Escriba sus direcciones en un archivo, una por línea: su oficina, su monitoreo y quien haga pruebas autorizadas. Después, en Linux y como administrador:

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow permitidas.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

- Usa su propia tabla de nftables y no toca nada más.
- El bloqueo dura una hora y crece con cada repetición, hasta un día.
- Nunca aplica más de 20 bloqueos por hora.
- El puerto 22 queda siempre abierto. Si administra el servidor por otro puerto, anote su dirección en el archivo.
- Si la mayor parte del tráfico viene de una dirección, probablemente es su proxy, y no la bloquea.

**Detrás de un proxy o una CDN**, configure primero la dirección real del cliente en su servidor web. nftables no puede bloquear a un cliente que llega a través de un proxy; en ese caso use `watch` sin `--block`.

## Cuándo bloquea

1. Una herramienta dice su nombre o deja su propia marca. Basta una petición.
2. Aparecen dos tipos distintos de señal en diez minutos, y al menos una es un ataque. Por ejemplo: buscar `/.env` e intentar una inyección SQL.

La conducta sola nunca bloquea. Pedir muchas páginas que no existen prueba que hay automatización, no un ataque: los buscadores también lo hacen.

ARTEX puede marcar las pruebas autorizadas como `ARTEX-Assessment/1.0`. Atalaya solo avisa de esa marca, porque cualquiera puede copiarla.

## Qué medimos

| Prueba | Resultado |
|---|---|
| Ocho herramientas reales contra un sitio de prueba, una corrida breve cada una | Todas bloqueadas. Cinco en la primera petición, Nuclei en la 4, Nikto en la 14 y dirsearch en la 16 |
| 10.000 peticiones reales a un sitio público (2015) | 0 bloqueos y 13 avisos |
| 237.184 peticiones reales a otro sitio público (2017 a 2022) | 131 bloqueos. Los leímos todos y cada uno sondeaba o atacaba |
| nftables, IPv4 e IPv6, en una red aislada | El atacante quedó fuera, sus vecinos no, y el desbloqueo funcionó |

**Límites de estas cifras.** La mitad del segundo sitio se usó para ajustar las reglas. La otra mitad se mantuvo aparte y, después de mirarla, hicimos más estricta una regla. Ambos sitios son pequeños y técnicos, así que mida en el suyo antes de bloquear. No contamos los ataques que pasaron inadvertidos. Los nombres de ARTEX salen de los registros de una instalación real, pero todavía no grabamos un ataque completo de ARTEX.

**Qué no puede ver.** El registro de acceso no trae el contenido ni las cabeceras de la petición. Un atacante paciente, que cambia de dirección y parece un navegador, puede pasar. Atalaya es una capa más; no reemplaza las actualizaciones ni un cortafuegos de aplicaciones web.

## Ayude a mejorarla

Son bienvenidas las reglas nuevas, las falsas alarmas y las correcciones: vea [CONTRIBUTING.md](CONTRIBUTING.md), que está en los dos idiomas. Una versión nueva solo se publica si no detecta más tarde ni da más falsas alarmas que la anterior. Los reconocimientos están en [CREDITS.md](CREDITS.md).

Úsela en servidores propios o que tenga permiso de proteger. [Licencia MIT](LICENSE).
