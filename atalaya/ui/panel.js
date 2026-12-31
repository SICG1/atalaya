const $ = id => document.getElementById(id);
const keep = (k, v) => { try { return v === undefined ? localStorage.getItem("atalaya." + k) : localStorage.setItem("atalaya." + k, v); } catch { return null; } };
const NS = "http://www.w3.org/2000/svg";
const FLAME = "M0 -9C3 -5 5 -3 5 1A5 5 0 0 1 -5 1C-5 -3 -2 -4 0 -9Z";

// Everything on the page is made here with text nodes: what an attacker wrote is never read as HTML.
function put(el, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter(x => x !== null && x !== undefined && x !== false));
  return el;
}
const h = (tag, props, ...kids) => put(document.createElement(tag), props, kids);
const s = (tag, props, ...kids) => put(document.createElementNS(NS, tag), props, kids);

const S = { role: keep("role") || "analyst", hours: +(keep("hours") || 24), who: keep("who") || "", pick: null, alert: null, list: [],
            sum: null, health: null, words: null, q: { q: "", tool: "", rule: "", state: "" }, typing: "" };
const w = (k, v = {}) => (S.words.panel[k] || k).replace(/\{(\w+)\}/g, (_, n) => v[n] ?? "");
const rule = id => S.words.rules[id] || w("rule_unknown", { id });
const num = n => new Intl.NumberFormat(S.words.lang).format(n);

function span(seconds) {
  seconds = Math.max(0, Math.round(seconds));
  const [n, unit] = seconds < 90 ? [seconds, "second"] : seconds < 5400 ? [Math.round(seconds / 60), "minute"]
    : seconds < 129600 ? [Math.round(seconds / 3600), "hour"] : [Math.round(seconds / 86400), "day"];
  return new Intl.NumberFormat(S.words.lang, { style: "unit", unit, unitDisplay: "long" }).format(n);
}
const now = () => Date.now() / 1000;
const ago = t => w("ago", { t: span(now() - t) });
const clock = (t, full) => new Intl.DateTimeFormat(S.words.lang, full ? { dateStyle: "medium", timeStyle: "medium" } : { timeStyle: "medium" }).format(t * 1000);
const time = t => h("time", { datetime: new Date(t * 1000).toISOString(), title: clock(t, true) }, ago(t));

async function ask(path, body) {
  const r = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Atalaya": "1" }, body: JSON.stringify(body) });
  if (r.status === 401 && path !== "login") { gate(); throw new Error("401"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(r.status), { data });
  return data;
}
let hush;
function say(text) { $("say").textContent = text; clearTimeout(hush); hush = setTimeout(() => $("say").textContent = "", 5000); }

const done = a => a.state === "attack" || a.state === "false";
const look = a => done(a) ? "done" : a.attack ? "attack" : "notice";
const sign = a => s("svg", { class: "sign " + look(a), viewBox: "-8 -11 16 19", role: "img", "aria-label": w(done(a) ? "s_" + a.state : a.attack ? "attack" : "notice") }, s("path", { d: FLAME }));
const tool = a => a.tool ? a.tool + (a.maybe ? "?" : "") : null;
const inside = a => a.source[0] === "@";     // it happened in a server: there is no address
const place = a => inside(a) ? a.source.slice(1) : a.source;
const RANK = { alarm: 2, block: 1, observe: 0 };
function gravest(a) {        // of the most serious signals, the last one: it is how far the attacker got
  const rank = r => RANK[(S.health.rules.find(x => x.id === r.rule) || {}).action] || 0;
  return a.rules.reduce((best, r) => rank(r) >= rank(best) ? r : best, a.rules[0] || {});
}
const title = a => tool(a) || rule(gravest(a).rule);
function technique(id) {
  const t = (S.health.rules.find(r => r.id === id) || {}).technique;
  return t ? h("a", { href: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`, target: "_blank", rel: "noreferrer noopener" }, t) : "";
}

/* ---- top ---- */
function top() {
  const role = r => h("button", { "aria-current": S.role === r ? "page" : null, onclick: () => { S.role = r; keep("role", r); top(); view(); $("main").focus({ preventScroll: true }); } }, w("r_" + r));
  const option = (v, text, now) => h("option", { value: v, selected: String(v) === String(now) }, text);
  $("top").replaceChildren(
    h("div", { class: "name" }, h("img", { src: "/icon.svg", alt: "" }), "Atalaya"),
    h("nav", { "aria-label": w("roles") }, ["analyst", "hunter", "lead", "admin"].map(role)),
    h("div", { class: "gap end" },
      S.health && h("span", { class: "muted" }, w(S.health.blocking ? "blocking" : "observing")),
      h("select", { "aria-label": w("period"), onchange: e => { S.hours = +e.target.value; keep("hours", S.hours); refresh(); } }, [1, 8, 24, 168, 720].map(n => option(n, w("last", { t: span(n * 3600) }), S.hours))),
      h("input", { "aria-label": w("your_name"), placeholder: w("your_name"), value: S.who, maxlength: 60, onchange: e => { S.who = e.target.value.trim(); keep("who", S.who); } }),
      h("select", { "aria-label": w("language"), onchange: e => { keep("lang", e.target.value); speak(e.target.value); } }, Object.entries(S.words.languages).map(([c, n]) => option(c, n, S.words.lang))),
      h("button", { onclick: () => theme(document.documentElement.dataset.theme === "dark" ? "light" : "dark") }, w("theme"))));
}
function theme(t) { document.documentElement.dataset.theme = t; keep("theme", t); }

/* ---- horizon: traffic is the land, each alert is a fire lit on it ---- */
function horizon() {
  const box = $("horizon"), sum = S.sum, W = Math.max(320, box.clientWidth - 48), H = 150, floor = 126, n = sum.ridge.length;
  const most = Math.max(1, ...sum.ridge.map(b => b[0]));
  const up = i => floor - 8 - 52 * Math.sqrt(sum.ridge[Math.min(n - 1, Math.max(0, i))][0] / most);
  const x = t => (t - sum.since) / (sum.until - sum.since) * W;
  let d = `M0 ${floor}L0 ${up(0)}`;
  for (let i = 0; i < n; i++) d += `L${((i + .5) / n * W).toFixed(1)} ${up(i).toFixed(1)}`;
  d += `L${W} ${up(n - 1)}L${W} ${floor}Z`;
  const last = [], fires = sum.alerts.slice(-400).map(a => {
    const px = Math.min(W - 6, Math.max(6, x(Math.max(a.first, sum.since)))), base = up(Math.floor(px / W * n));
    let row = 0; while (last[row] !== undefined && px - last[row] < 11 && row < 4) row++;
    last[row] = px;
    const y = Math.max(12, base - 20 - row * 13), name = `${a.tool || w(a.attack ? "attack" : "notice")}, ${place(a)}, ${clock(a.first, true)}`;
    return s("g", { class: "fire " + look(a) + (a.id === S.pick ? " picked" : ""), onclick: () => open(a.id) },
      s("title", {}, name), s("line", { class: "mast", x1: px, x2: px, y1: y + 5, y2: base }), s("path", { d: FLAME, transform: `translate(${px.toFixed(1)} ${y.toFixed(1)})` }));
  });
  const long = S.hours > 48, mark = t => new Intl.DateTimeFormat(S.words.lang, long ? { day: "numeric", month: "short" } : { hour: "2-digit", minute: "2-digit" }).format(t * 1000);
  const attacks = sum.alerts.filter(a => a.attack).length;
  box.replaceChildren(s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": w("horizon", { n: num(sum.ridge.reduce((a, b) => a + b[0], 0)), a: num(attacks) }) },
    s("path", { class: "land", d }), fires,
    [0, .25, .5, .75, 1].map(f => s("text", { x: f * W, y: H - 7, "text-anchor": f === 0 ? "start" : f === 1 ? "end" : "middle" }, f === 1 ? w("now") : mark(sum.since + f * (sum.until - sum.since))))));
}

/* ---- one alert ---- */
async function open(id) {
  S.pick = id;
  try { S.alert = await ask("alert/" + id); } catch { return; }
  if (S.role === "lead" || S.role === "admin") { S.role = "analyst"; keep("role", S.role); top(); }
  horizon(); view();
}
async function act(path, body, text) {
  if (!S.who) { say(w("need_name")); $("top").querySelector("input").focus(); return; }
  try {
    const r = await ask(path, { ...body, who: S.who });
    if (r.applied === false) say(w("not_blocked") + " " + ({ observing: w("why_observing"), allowed: w("allowed") }[r.why] || r.why));
    else if (text) say(w(text));
    S.typing = "";
  } catch (e) { say(w("failed") + " " + ((e.data || {}).why || "")); }
  await refresh();
}
function detail() {
  const a = S.alert;
  if (!a) return h("div", { class: "detail" }, S.list.length ? h("p", { class: "muted" }, w("pick_one")) : null);
  const set = (state, text) => act("alert/" + a.id, { state }, text);
  const note = h("textarea", { "aria-label": w("note"), placeholder: w("note"), value: S.typing, oninput: e => S.typing = e.target.value });
  return h("article", { class: "detail" + (a.attack ? "" : " notice-only") },
    h("button", { class: "back", onclick: () => { S.alert = S.pick = null; view(); } }, w("back")),
    h("div", {}, h("h1", {}, title(a), " ", h("span", { class: "muted" }, place(a))),
      a.kind && h("p", {}, w("kind_" + a.kind) + "."),
      h("p", { class: "muted" }, inside(a) ? w("events", { n: num(a.requests) }) : a.requests < 2 ? w("fact_one") : w("facts", { n: num(a.requests), t: span(a.last - a.first) }), " ", w("last_seen"), " ", time(a.last), ". ",
        w("s_" + a.state) + (a.owner ? ", " + a.owner : "") + ".", a.maybe ? " " + w("maybe") : "")),
    h("div", { class: "gap" },
      a.state === "new" && h("button", { class: "main", onclick: () => set("open", "taken") }, w("take")),
      !done(a) && h("button", { class: a.state === "open" ? "main" : null, onclick: () => set("attack", "closed_attack") }, w("was_attack")),
      !done(a) && h("button", { onclick: () => set("false", "closed_false") }, w("was_false")),
      done(a) && h("button", { onclick: () => set("open", "reopened") }, w("reopen")),
      inside(a) ? null : a.block === "on" ? h("button", { onclick: () => act("unblock", { source: a.source }, "released") }, w("release"))
        : h("button", { onclick: () => act(`alert/${a.id}/block`, {}, "blocked_ok") }, w("block"))),
    h("section", {}, h("h2", {}, w("why")), h("ul", { class: "why" }, a.rules.map(r => h("li", {}, rule(r.rule), h("br"), h("code", {}, r.evidence), " ", h("span", { class: "muted" }, r.rule, " ", technique(r.rule)))))),
    h("section", {}, h("h2", {}, w(inside(a) ? "happened" : "requests")),
      h("div", { class: "lines", tabindex: 0 }, h("table", { class: "mono" }, h("tbody", {}, a.lines.map(l => h("tr", {}, h("td", { class: "muted" }, clock(l.time)), h("td", {}, l.method), h("td", { class: "num" + (l.status >= 500 ? " bad" : "") }, l.status || ""), a.lines.some(x => x.host) && h("td", { class: "muted" }, l.host), h("td", {}, l.path)))))),
      a.requests > a.lines.length && h("p", { class: "muted" }, w("first_only", { n: num(a.lines.length) })),
      !inside(a) && h("p", { class: "muted" }, w("said_to_be"), " ", h("code", {}, [...new Set(a.lines.map(l => l.agent))].slice(0, 4).join("  |  ") || "-"))),
    h("section", {}, h("h2", {}, w("history")),
      h("ol", { class: "notes" }, a.notes.map(n => h("li", {}, h("strong", {}, n.who), " ", h("span", { class: "muted" }, w("n_" + n.what), ", ", time(n.time)), n.text && h("div", {}, n.text)))),
      note, h("button", { onclick: () => S.typing.trim() && act("alert/" + a.id, { text: S.typing }, "noted") }, w("add_note"))),
    a.before.length > 0 && h("section", {}, h("h2", {}, w("before")), a.before.map(b => h("p", {}, h("button", { class: "link", onclick: () => open(b.id) }, clock(b.last, true)), " ", b.tool || "", " ", h("span", { class: "muted" }, w("s_" + b.state))))));
}

/* ---- the four views ---- */
const views = {
  analyst() {
    const queue = S.list.map(a => h("li", {}, h("button", { "aria-current": a.id === S.pick ? "true" : null, "data-id": a.id, onclick: () => open(a.id) },
      sign(a), h("strong", {}, title(a)), h("span", { class: "muted" }, ago(a.last)),
      h("span", { class: "low" }, h("span", { class: "mono" }, place(a)), h("span", {}, a.block === "on" ? w("is_blocked") : a.owner || w("s_" + a.state))))));
    return h("div", { class: "watch" + (S.alert ? " open" : "") },
      h("div", { class: "side" }, h("h2", {}, w("waiting", { n: num(S.list.length) })),
        queue.length ? h("ul", { class: "queue" }, queue) : h("div", { class: "empty" }, h("h2", {}, w("quiet")), h("p", { class: "muted" }, w("quiet_more"))),
        h("p", { class: "muted keys" }, h("kbd", {}, "J"), " ", h("kbd", {}, "K"), " " + w("k_move") + "  ", h("kbd", {}, "T"), " " + w("take") + "  ", h("kbd", {}, "A"), " " + w("was_attack") + "  ", h("kbd", {}, "F"), " " + w("was_false") + "  ", h("kbd", {}, "B"), " " + w("block"))),
      detail());
  },
  hunter() {
    const q = S.q, pick = (k, label, options) => h("select", { "aria-label": label, onchange: e => { q[k] = e.target.value; find(); } }, h("option", { value: "" }, label), options.map(([v, text]) => h("option", { value: v, selected: v === q[k] }, text)));
    const ids = [...new Set(S.health.rules.map(r => r.id))].sort();
    return h("div", { class: "hunt" }, h("form", { class: "gap search", onsubmit: e => { e.preventDefault(); find(); } },
        h("input", { type: "search", id: "q", value: q.q, placeholder: w("search_hint"), "aria-label": w("search"), oninput: e => q.q = e.target.value }), h("button", { class: "main" }, w("search")),
        pick("tool", w("any_tool"), Object.keys(S.sum.tools).filter(Boolean).sort().map(t => [t, t])), pick("rule", w("any_rule"), ids.map(i => [i, `${i} ${rule(i)}`.slice(0, 70)])),
        pick("state", w("any_state"), ["new", "open", "attack", "false"].map(x => [x, w("s_" + x)])),
        h("a", { href: "/api/alerts.csv?" + query(1000), download: "atalaya.csv" }, w("export"))),
      S.alert ? [h("button", { class: "link", onclick: () => { S.alert = S.pick = null; view(); } }, w("back_results")), detail()] :
      S.found && S.found.length ? h("table", { class: "rows" }, h("thead", {}, h("tr", {}, [w("when"), w("address"), w("tool"), w("why")].map(x => h("th", {}, x)), h("th", { class: "num" }, w("asked")), h("th", {}, w("state")))),
        h("tbody", {}, S.found.map(a => h("tr", { tabindex: 0, onclick: () => open(a.id), onkeydown: e => e.key === "Enter" && open(a.id) }, h("td", {}, clock(a.last, true)), h("td", { class: "mono" }, place(a)), h("td", {}, sign(a), " ", tool(a) || ""), h("td", {}, a.rules.map(r => rule(r.rule)).join("; ")), h("td", { class: "num" }, num(a.requests)), h("td", {}, w("s_" + a.state))))))
        : h("div", { class: "empty" }, h("h2", {}, w("nothing")), h("p", { class: "muted" }, w("nothing_more"))));
  },
  lead() {
    const all = S.sum.alerts, attacks = all.filter(a => a.attack).length, closed = all.filter(done).length, wrong = all.filter(a => a.state === "false").length;
    const table = (head, rows) => { const most = Math.max(1, ...rows.map(r => r[1])); return h("table", {}, h("thead", {}, h("tr", {}, head.map((x, i) => h("th", { class: i ? "num" : null }, x)))),
      h("tbody", {}, rows.map(r => h("tr", {}, h("td", {}, r[0], s("svg", { class: "bar", width: r[1] / most * 100 + "%", height: 6, "aria-hidden": "true" })), r.slice(1).map(v => h("td", { class: "num" }, num(v))))))); };
    const by = (o, name) => Object.entries(o).sort((a, b) => b[1][0] - a[1][0]).slice(0, 12).map(([k, v]) => [name(k), v[0], v[1]]);
    const b = (k, v) => { const [x, y] = w(k, { n: "\u0000" }).split("\u0000"); return [x, h("b", {}, v), y ?? "", " "]; };
    return h("div", {}, h("p", { class: "lead" }, w("in_period", { t: span(S.hours * 3600) }), " ", b("l_attacks", num(attacks)), b("l_waiting", num(all.length - closed)), S.sum.take !== null && b("l_take", span(S.sum.take)), S.sum.close !== null && b("l_close", span(S.sum.close)), closed > 0 && b("l_false", new Intl.NumberFormat(S.words.lang, { style: "percent" }).format(wrong / closed))),
      h("div", { class: "two" },
        h("section", {}, h("h2", {}, w("tools_seen")), table([w("tool"), w("alerts"), w("false_alarms")], by(S.sum.tools, k => k || w("no_tool")))),
        h("section", {}, h("h2", {}, w("rules_seen")), table([w("rule"), w("alerts"), w("false_alarms")], by(S.sum.rules, rule))),
        h("section", {}, h("h2", {}, w("team")), Object.keys(S.sum.people).length ? table([w("person"), w("closed")], Object.entries(S.sum.people).sort((x, y) => y[1] - x[1])) : h("p", { class: "muted" }, w("team_none")))),
      h("p", { class: "after" }, h("button", { onclick: () => print() }, w("print"))));
  },
  admin() {
    const x = S.health, count = id => (S.sum.rules[id] || [0, 0]);
    return h("div", {}, h("p", { class: "lead" }, w(x.blocking ? "a_blocking" : "a_observing", { n: x.applied, m: x.limit })), x.error && h("p", { class: "trouble" }, x.error),
      h("div", { class: "two" },
        h("section", {}, h("h2", {}, w("logs")), h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, w("file")), h("th", { class: "num" }, w("read")), h("th", { class: "num" }, w("unread")), h("th", {}, w("last_line")))),
          h("tbody", {}, x.logs.map(l => h("tr", {}, h("td", { class: "mono" }, l.path, l.error && h("div", { class: "trouble" }, l.error)), h("td", { class: "num" }, num(l.read)), h("td", { class: "num" }, num(l.unread)), h("td", {}, l.last ? time(l.last) : l.ready ? "-" : w("reading")))))), x.logs.some(l => l.unread > l.read) && h("p", { class: "trouble" }, w("bad_format"))),
        h("section", {}, h("h2", {}, w("files")), x.folders.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, w("folder")), h("th", { class: "num" }, w("how_many")), h("th", {}, w("last_look")))),
          h("tbody", {}, x.folders.map(f => h("tr", {}, h("td", { class: "mono" }, f.path, f.error && h("div", { class: "trouble" }, f.error)), h("td", { class: "num" }, num(f.files)), h("td", {}, f.last ? time(f.last) : w("reading")))))) : h("p", { class: "muted" }, w("files_none"))),
        h("section", {}, h("h2", {}, w("blocked_now", { n: num(x.blocked.length) })), x.blocked.length ? h("table", {}, h("tbody", {}, x.blocked.map(b => h("tr", {}, h("td", { class: "mono" }, b.source), h("td", {}, b.left ? w("left", { t: span(b.left) }) : ""), h("td", {}, h("button", { onclick: () => act("unblock", { source: b.source }, "released") }, w("release"))))))) : h("p", { class: "muted" }, w("blocked_none"))),
        h("section", {}, h("h2", {}, w("allowed")), x.allow.length ? h("p", { class: "mono" }, x.allow.join(", ")) : h("p", { class: "muted" }, w("allowed_none")), h("p", { class: "muted" }, w("kept", { n: x.keep }), " Atalaya ", x.version))),
      weak(x.programs),
      h("section", { class: "after" }, h("h2", {}, w("rules_all")), h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, w("rule")), h("th", {}, w("does")), h("th", { class: "num" }, w("alerts")), h("th", { class: "num" }, w("false_alarms")))),
        h("tbody", {}, [...x.rules].sort((a, b) => a.id < b.id ? -1 : 1).map(r => h("tr", {}, h("td", {}, rule(r.id), " ", h("span", { class: "muted mono" }, r.id, " ", technique(r.id))), h("td", {}, w("does_" + r.action)), count(r.id).map(n => h("td", { class: "num" }, num(n)))))))));
  }
};
function weak(p) {
  const some = p.list.filter(x => x.exploited.length || x.update || S.all);
  return h("section", { class: "after" }, h("h2", {}, w("programs")), p.error && h("p", { class: "trouble" }, p.error),
    !p.on ? h("p", { class: "muted" }, w("programs_none")) : !p.last ? !p.error && h("p", { class: "muted" }, w("reading")) : [
      h("p", {}, w("programs_facts", { n: num(p.list.length), u: num(p.list.filter(x => x.update).length), k: num(p.list.filter(x => x.exploited.length).length) }), " ", h("span", { class: "muted" }, w("last_look"), " ", time(p.last))),
      some.length > 0 && h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, w("program")), h("th", {}, w("version")), h("th", { class: "num" }, w("flaws")), h("th", {}, w("what_to_do")))),
        h("tbody", {}, some.map(x => h("tr", {}, h("td", {}, x.name), h("td", { class: "mono" }, x.version), h("td", { class: "num", title: x.flaws.slice(0, 40).join(" ") }, num(x.flaws.length)),
          h("td", { class: x.exploited.length ? "trouble" : null }, [x.exploited.length && w("exploited") + " " + x.exploited.join(", ") + ".", x.update ? w("update_ready") : w("no_update")].filter(Boolean).join(" ")))))),
      p.list.length > some.length && h("button", { onclick: () => { S.all = true; view(); } }, w("show_all"))]);
}
const query = limit => new URLSearchParams({ ...S.q, since: now() - S.hours * 3600, limit }).toString();
async function find() { S.alert = S.pick = null; S.found = await ask("alerts?" + query(300)); view(); $("q")?.focus(); }

function view() {
  if (!S.sum || !S.health) return;
  const main = $("main"), at = document.activeElement, id = at?.dataset?.id, isNote = at?.tagName === "TEXTAREA", caret = isNote ? at.selectionStart : 0, isSearch = at?.id === "q", scroll = main.querySelector(".lines")?.scrollTop || 0;
  main.replaceChildren(views[S.role]());
  const lines = main.querySelector(".lines"); if (lines) lines.scrollTop = scroll;
  if (id) main.querySelector(`[data-id="${id}"]`)?.focus();
  if (isNote) { const t = main.querySelector("textarea"); t?.focus(); t?.setSelectionRange(caret, caret); }
  if (isSearch) $("q")?.focus();
  document.title = (S.list.length ? `(${S.list.length}) ` : "") + "Atalaya";
}
let busy = false, again = false;
async function refresh() {
  if (busy) { again = true; return; }
  busy = true;
  try {
    [S.sum, S.list, S.health] = await Promise.all([ask("summary?hours=" + S.hours), ask("alerts?state=waiting&limit=200"), ask("health")]);
    if (S.role === "hunter") S.found = await ask("alerts?" + query(300));
    if (S.pick) S.alert = await ask("alert/" + S.pick);
    if (!$("top").querySelector("input")?.matches(":focus")) top();
    horizon();
    if (!document.activeElement?.matches("select, #q")) view();
  } finally { busy = false; if (again) { again = false; refresh(); } }
}

document.addEventListener("keydown", e => {
  if (e.ctrlKey || e.metaKey || e.altKey || !S.words || e.target.matches("input, textarea, select")) return;
  const k = e.key.toLowerCase(), i = S.list.findIndex(a => a.id === S.pick), a = S.alert;
  if (k === "/") { e.preventDefault(); S.role = "hunter"; top(); find(); }
  if (S.role !== "analyst") return;
  if ((k === "j" || k === "arrowdown") && S.list[i + 1]) { e.preventDefault(); open(S.list[i + 1].id); }
  if ((k === "k" || k === "arrowup") && i > 0) { e.preventDefault(); open(S.list[i - 1].id); }
  if (!a || done(a)) return;
  if (k === "t" && a.state === "new") act("alert/" + a.id, { state: "open" }, "taken");
  if (k === "a") act("alert/" + a.id, { state: "attack" }, "closed_attack");
  if (k === "f") act("alert/" + a.id, { state: "false" }, "closed_false");
  if (k === "b" && a.block !== "on" && !inside(a)) act(`alert/${a.id}/block`, {}, "blocked_ok");
});

function gate(wrong) {
  $("horizon").replaceChildren(); $("top").replaceChildren(h("div", { class: "name" }, h("img", { src: "/icon.svg", alt: "" }), "Atalaya"));
  const key = h("input", { type: "password", autocomplete: "off", "aria-label": w("key") });
  $("main").replaceChildren(h("form", { class: "empty", onsubmit: e => { e.preventDefault(); login(key.value); } }, h("h2", {}, w("key")), h("p", { class: "muted" }, w("key_more")), wrong && h("p", { class: "trouble" }, w("key_wrong")), h("p", { class: "gap" }, key, h("button", { class: "main" }, w("enter")))));
  key.focus();
}
async function login(key) { try { await ask("login", { key }); start(); } catch { gate(true); } }
async function speak(code) {
  S.words = await ask("words" + (code ? "?lang=" + encodeURIComponent(code) : ""));
  document.documentElement.lang = S.words.lang;
  if (S.sum) { top(); horizon(); view(); }
}
let stream;
async function start() {
  await refresh();
  stream?.close(); stream = new EventSource("/api/events");
  stream.onmessage = () => refresh().catch(() => {});
  stream.onerror = () => say(w("lost"));
}
addEventListener("resize", () => S.sum && horizon());
setInterval(() => S.sum && !document.hidden && refresh().catch(() => {}), 30000);
(async () => {
  theme(keep("theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  await speak(keep("lang"));
  const key = location.hash.slice(1);
  if (key) { history.replaceState(null, "", "/"); return login(key); }
  start().catch(() => {});
})();
