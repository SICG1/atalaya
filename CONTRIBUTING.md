# Contributing

[Español más abajo](#cómo-aportar)

## A new rule

One rule is one file in `atalaya/rules/`. Copy a similar one and change it:

```toml
id = "AT-0050"
title = "What it detects"
family = "attack-sql"        # rules of the same kind share a family
action = "observe"           # a new rule starts by observing
field = "path"               # "path", "agent", "referer", "system" (the system log), "file" or "program"
technique = "T1190"          # its number in MITRE ATT&CK, if it has one
pattern = '''regular expression'''
detects = ['''two or more real attack examples''', '''...''']
ignores = ['''two or more legitimate examples that look similar''', '''...''']
```

1. Take the evidence from the tool itself: its source code, or traffic you recorded in your own lab. Say which one in the pull request.
2. Write the rule yourself. Do not paste rules from other projects: their licenses may not allow it.
3. Never include addresses, names or secrets of real people. Use `203.0.113.0/24` and `2001:db8::/32`.
4. Run the three checks:

```bash
python3 -m atalaya check
python3 -m unittest discover -s tests
python3 tests/measure.py
```

Then add the title of the rule to every file in `atalaya/locales/`. If you do not know a language, put the English title and say so: somebody will translate it.

Only rules about the agent, and two about behaviour, can block on their own: another site can forge the path. A rule moves from `observe` to `block` in a separate pull request, with proof that it raised no false alarms on real traffic.

## A connector

Whom to tell and where to block is one file in `atalaya/connectors/`. Copy the most similar one. Take the format from the official documentation, put its address in `docs`, and write in `tested` the version of the real program with which you tried it. Leave it out if you did not. Then add it to [docs/connectors.md](docs/connectors.md).

## A language

Each language is one file in `atalaya/locales/` and one guide, `README.<code>.md`. To add one, copy `en.toml` and a guide, and translate the text. Keep `{n}` and the commands as they are; the tests compare them. The first translations have not been reviewed by native speakers, so corrections are very welcome.

## A false alarm

It is the most useful report. Open an issue with the rule number and the request, without the visitor's address.

## Code

Standard library only. Keep it small, and add a test for each change of behaviour.

You are the author of what you contribute, under the MIT license, and your name goes in [CREDITS.md](CREDITS.md).

---

# Cómo aportar

## Una regla nueva

Una regla es un archivo en `atalaya/rules/`. Copie una parecida y cámbiela, como en el ejemplo de arriba.

1. Tome la evidencia de la propia herramienta: su código fuente, o tráfico grabado en su laboratorio. Diga cuál de los dos en la propuesta.
2. Escriba usted la regla. No pegue reglas de otros proyectos: su licencia puede no permitirlo.
3. No incluya direcciones, nombres ni claves de personas reales. Use `203.0.113.0/24` y `2001:db8::/32`.
4. Ejecute las tres comprobaciones del ejemplo.
5. Agregue el título de la regla a cada archivo de `atalaya/locales/`. Si no conoce un idioma, deje el título en inglés y dígalo: alguien lo traducirá.

Solo las reglas sobre el nombre del programa pueden bloquear por sí solas, porque otro sitio puede falsificar la ruta. Una regla pasa de observar a bloquear en una propuesta aparte, con prueba de que no dio falsas alarmas en tráfico real.

## Un idioma

Cada idioma es un archivo en `atalaya/locales/` y una guía, `README.<código>.md`. Para agregar uno, copie `en.toml` y una guía, y traduzca el texto. Deje igual `{n}` y los comandos: las pruebas los comparan. Hablantes nativos aún no revisan las primeras traducciones, así que toda corrección es bienvenida.

## Una falsa alarma

Es el aviso más útil. Abra un issue con el número de la regla y la petición, sin la dirección del visitante.

## Código

Solo la biblioteca estándar de Python. Mantenga los cambios pequeños y agregue una prueba por cada cambio de conducta.

Usted es autor de lo que aporta, bajo la licencia MIT, y su nombre queda en [CREDITS.md](CREDITS.md).
