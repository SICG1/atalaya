# Contributing

[Español más abajo](#cómo-aportar)

## A new rule

One rule is one file in `atalaya/rules/`. Copy a similar one and change it:

```toml
id = "AT-0050"
title = "What it detects"
title_es = "Qué detecta"
family = "attack-sql"        # rules of the same kind share a family
action = "observe"           # a new rule starts by observing
field = "path"               # "path" or "agent"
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

Only rules about the agent can block on their own: another site can forge the path. A rule moves from `observe` to `block` in a separate pull request, with proof that it raised no false alarms on real traffic.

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

Solo las reglas sobre el nombre del programa pueden bloquear por sí solas, porque otro sitio puede falsificar la ruta. Una regla pasa de observar a bloquear en una propuesta aparte, con prueba de que no dio falsas alarmas en tráfico real.

## Una falsa alarma

Es el aviso más útil. Abra un issue con el número de la regla y la petición, sin la dirección del visitante.

## Código

Solo la biblioteca estándar de Python. Mantenga los cambios pequeños y agregue una prueba por cada cambio de conducta.

Usted es autor de lo que aporta, bajo la licencia MIT, y su nombre queda en [CREDITS.md](CREDITS.md).
