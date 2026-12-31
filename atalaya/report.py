"""One page that opens in any browser, without a server and without loading anything from outside."""
from collections import Counter
from datetime import datetime, timezone
from html import escape

from .i18n import language, t

STYLE = """:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%}td,th{text-align:start;padding:.4rem .6rem;border-bottom:1px solid #8884;vertical-align:top}
td{overflow-wrap:anywhere}meter{width:12rem}.n{font-size:2rem;font-weight:600}.c{display:flex;gap:3rem;flex-wrap:wrap}"""
MOST = 500


def page(decisions, total, unread):
    blocks = [d for d in decisions if d.action == "block"]
    rules = Counter(f"{r['title']} [{r['rule']}]" for d in decisions for r in d.reasons)
    top = max(rules.values(), default=1)
    numbers = [(total, "n_requests"), (len({d.source for d in blocks}), "n_blocked"),
               (len(decisions) - len(blocks), "n_notices"), (unread, "n_unread")]
    cards = "".join(f'<div><div class="n">{n}</div>{escape(t(key))}</div>' for n, key in numbers)
    bars = "".join(f'<tr><td>{escape(name)}</td><td><meter max="{top}" value="{n}">{n}</meter> {n}</td></tr>'
                   for name, n in rules.most_common())
    rows = "".join(
        f"<tr><td>{escape(d.source)}</td><td>{datetime.fromtimestamp(d.time, timezone.utc):%Y-%m-%d %H:%M:%S}</td><td>"
        + "<br>".join(f"{escape(r['title'])} <code>{escape(r['evidence'])}</code>" for r in d.reasons) + "</td></tr>"
        for d in blocks[:MOST])
    return (f'<!doctype html><html lang="{language()}"><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width"><title>Atalaya</title><style>{STYLE}</style>'
            f'<h1>Atalaya</h1><div class="c">{cards}</div><h2>{escape(t("by_rule"))}</h2><table>{bars}</table>'
            f'<h2>{escape(t("n_blocked"))}</h2><table><tr><th>{escape(t("address"))}</th><th>{escape(t("when"))}</th>'
            f'<th>{escape(t("why"))}</th></tr>{rows}</table>'
            + (f"<p>{MOST} / {len(blocks)}</p>" if len(blocks) > MOST else "") + "</html>\n")
