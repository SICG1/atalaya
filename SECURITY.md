# Security and bug bounty

[Español más abajo](#seguridad-y-programa-de-fallas)

Found a flaw in Atalaya? Report it in private and you will appear in the [hall of fame](HALL_OF_FAME.md).

## How to report

Use the **Report a vulnerability** button in the [Security tab](https://github.com/SICG1/atalaya/security/advisories/new). Please do not open a public issue. Tell us:

1. The version, and how you run it.
2. The steps, on an installation of your own, and what you expected.
3. What an attacker would gain.
4. The name you want in the hall of fame, or that you prefer to stay out of it.

## What counts

| Severity | Examples |
|---|---|
| Critical | Running code on the server through a log line, a file name or the panel |
| High | Making Atalaya block an innocent visitor, entering the panel without its key, or changing data through the assistant connection |
| Medium | Hiding a clear attack from it with one trick, or stopping it with a request |
| Low | Seeing data that should not be shown, with little effect |

These do not count: attacks that the guide already lists as limits, a new tool that has no rule yet (send it as [a rule](CONTRIBUTING.md)), flaws that need root on the same server, and reports from a scanner without a proof.

## The rules

- Test only on your own installation. Never on a site or server of somebody else, even if it uses Atalaya.
- Do not read, change or delete data of other people.
- Keep the flaw private until there is a corrected version, or until we agree on a date.

If you follow these rules, we welcome your research and will not take legal action because of it.

## What you get

- Your name, and a link if you want one, in the hall of fame and in the changes of the corrected version.
- Credit in the published advisory. When the flaw deserves a CVE, we ask GitHub for one.
- There is no payment: this is a free project.

The corrected version is the latest one. Older versions do not receive corrections.

---

# Seguridad y programa de fallas

¿Encontró una falla en Atalaya? Infórmela en privado y aparecerá en el [muro de la fama](HALL_OF_FAME.md).

## Cómo informarla

Use el botón **Report a vulnerability** de la [pestaña Security](https://github.com/SICG1/atalaya/security/advisories/new). No abra un aviso público. Indique:

1. La versión y cómo la ejecuta.
2. Los pasos, en una instalación propia, y qué esperaba que ocurriera.
3. Qué ganaría un atacante.
4. El nombre que quiere en el muro de la fama, o si prefiere no aparecer.

## Qué cuenta

| Gravedad | Ejemplos |
|---|---|
| Crítica | Ejecutar código en el servidor con una línea del registro, un nombre de archivo o el panel |
| Alta | Lograr que Atalaya bloquee a un visitante inocente, entrar al panel sin su clave o cambiar datos desde la conexión del asistente |
| Media | Ocultarle un ataque claro con un truco, o detenerla con una petición |
| Baja | Ver datos que no deberían mostrarse, con poco efecto |

No cuentan los ataques que la guía ya declara como límites, ni una herramienta nueva que aún no tiene regla: envíela como [regla](CONTRIBUTING.md). Tampoco las fallas que exigen ser root en el mismo servidor, ni los informes de un escáner sin una prueba.

## Las reglas

- Pruebe solo en su propia instalación. Nunca en el sitio o servidor de otra persona, aunque use Atalaya.
- No lea, cambie ni borre datos de otras personas.
- Mantenga la falla en privado hasta que exista una versión corregida o hasta que acordemos una fecha.

Si cumple estas reglas, agradecemos su investigación y no tomaremos acciones legales por ella.

## Qué recibe

- Su nombre, con un enlace si lo desea, en el muro de la fama y en los cambios de la versión corregida.
- El crédito en el aviso publicado. Cuando la falla merezca un CVE, se lo pedimos a GitHub.
- No hay pago: este es un proyecto gratuito.

La versión corregida es siempre la más reciente. Las anteriores no reciben correcciones.
