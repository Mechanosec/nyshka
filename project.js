"use strict";
// The project page: a tree, a force-laid graph and an inspector over /project/{id}/graph.
// Every value comes from reports, so it goes in only through textContent and setAttribute.
const $ = (selector) => document.querySelector(selector);
const pid = $("#project").dataset.id;
const lang = document.documentElement.lang;
const SVG = "http://www.w3.org/2000/svg";
const colors = { domain: "#89b4fa", phone: "#a6e3a1", email: "#fab387", nick: "#cba6f7", ip: "#94e2d5", wallet: "#f9e2af" };
const grey = "#6c7086";
const svg = $("#graph");
const world = $("#world");
const pendingLayer = document.createElementNS(SVG, "g");

let graph = { nodes: [], edges: [] };
let words = {};
let byId = new Map();
let selected = "";
let runs = 0;
let stale = false; // the inspector skipped a change while a note had focus
let nodeEls = new Map(); // node id -> its <g>
let links = []; // drawn edges: {e, path, label}
let shown = []; // nodes on the graph
const pos = new Map(); // node id -> {x, y, vx, vy, fixed}; kept across reloads so the picture does not jump
const pending = new Map(); // run number -> {q, parent, lead, total, done}
const view = { x: 0, y: 0, k: 1, moved: false };

const w = (key) => words[key] ?? key;
const short = (s) => (s.length > 28 ? s.slice(0, 27) + "…" : s);
const color = (n) => (n.missing ? grey : colors[n.kind] ?? grey);
// keyOf repeats leadKey: an open lead's id is already its key.
const keyOf = (n) => (n.open ? n.id : `${n.kind}:${n.label.toLowerCase()}`);
const digging = (n) => [...pending.values()].some((r) => r.lead === n.id);

function el(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text != null) e.textContent = text;
  return e;
}

function sv(tag, attrs = {}) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

function button(text, className, onClick) {
  const b = el("button", className, text);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

function say(text) {
  $("#msg").textContent = text;
  $("#msg").hidden = !text;
}

// pill fills a status pill with "label value · label value".
function pill(target, parts) {
  target.replaceChildren();
  parts.forEach(([label, value, className], i) => {
    if (i) target.append(" · ");
    target.append(label + " ", el("b", className, String(value)));
  });
}

// load reads the graph, or applies a change that answers with it.
async function load(path = `/project/${pid}/graph`, form) {
  try {
    const res = await fetch(path, form ? { method: "POST", body: new URLSearchParams(form) } : {});
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || res.statusText);
    graph = data.graph;
    words = data.words;
    pill($("#serper"), [["Serper", data.serper ?? 0]]);
    render();
    return true;
  } catch (err) {
    say(`${w("p.error")}: ${err.message}`);
    return false;
  }
}

function render() {
  byId = new Map(graph.nodes.map((n) => [n.id, n]));
  if (!byId.has(selected)) selected = "";
  // A node marked "not mine" leaves the graph together with what grew from it.
  const hidden = new Set();
  const hide = (id) => {
    if (hidden.has(id)) return;
    hidden.add(id);
    for (const n of graph.nodes) if (n.parent === id) hide(n.id);
  };
  for (const n of graph.nodes) if (n.not_mine) hide(n.id);
  const scans = graph.nodes.filter((n) => !n.open).length;
  const leads = graph.nodes.filter((n) => n.open && !hidden.has(n.id)).length;
  const matches = graph.edges.filter((e) => e.cross && !hidden.has(e.from) && !hidden.has(e.to)).length;
  pill($("#counts"), [[w("p.scans"), scans], [w("p.openLeads"), leads], [w("p.matches"), matches, "x"]]);
  $("#treeCount").textContent = `${scans} · ${leads}`;
  renderTree(hidden);
  renderGraph(hidden);
  if (document.activeElement?.matches("textarea.note")) stale = true; // keep a note being typed; its blur catches up
  else renderInspector();
}

function renderTree(hidden) {
  const tree = $("#tree");
  tree.replaceChildren();
  if (!graph.nodes.length) {
    tree.append(el("p", "dim", w("p.empty")));
    return;
  }
  const crossed = new Set(graph.edges.filter((e) => e.cross).map((e) => e.to));
  const branch = (list) => {
    const ul = el("ul");
    for (const n of list) {
      if (hidden.has(n.id)) continue;
      const li = el("li");
      li.append(item(n, crossed.has(n.id)));
      const kids = graph.nodes.filter((c) => c.parent === n.id && !hidden.has(c.id));
      if (kids.length) li.append(branch(kids));
      ul.append(li);
    }
    return ul;
  };
  const roots = branch(graph.nodes.filter((n) => !byId.has(n.parent)));
  roots.className = "tree";
  tree.append(roots);
  const gone = graph.nodes.filter((n) => n.not_mine);
  if (gone.length) {
    tree.append(el("h4", "", `${w("p.notmine")} · ${gone.length}`));
    for (const n of gone) tree.append(item(n, false, "struck"));
  }
}

function item(n, crossed, extra) {
  const b = button("", "node", () => select(n.id));
  b.dataset.id = n.id;
  b.classList.toggle("open", !!n.open);
  b.classList.toggle("gone", !!(n.legacy || n.missing));
  b.classList.toggle("sel", n.id === selected);
  if (extra) b.classList.add(extra);
  b.append(el("i", "dot " + (n.open ? "d-open" : "d-" + n.kind)), el("span", "v", n.label));
  if (crossed) b.append(el("span", "x", "⚡"));
  if (!n.open && !n.missing) b.append(el("span", "n", String(n.findings)));
  b.title = n.label;
  return b;
}

function renderGraph(hidden) {
  shown = graph.nodes.filter((n) => !hidden.has(n.id));
  const fresh = shown.filter((n) => !pos.has(n.id)).length;
  for (const n of shown) {
    if (pos.has(n.id)) continue;
    const p = pos.get(n.parent) ?? { x: 0, y: 0 }; // a new node starts beside its parent
    pos.set(n.id, { x: p.x + (Math.random() - 0.5) * 80, y: p.y + (Math.random() - 0.5) * 80, vx: 0, vy: 0 });
  }
  const edgeLayer = sv("g", { fill: "none", "stroke-width": "1.6", "stroke-linecap": "round" });
  const named = new Set();
  const labelLayer = sv("g", { "font-size": "10", fill: "#f5c2e7", "text-anchor": "middle" });
  links = graph.edges.filter((e) => byId.has(e.from) && byId.has(e.to) && !hidden.has(e.from) && !hidden.has(e.to)).map((e) => {
    const to = byId.get(e.to);
    const path = sv("path", e.cross ? { stroke: "#f5c2e7", "stroke-dasharray": "6 6", filter: "url(#glow)", opacity: ".9" }
      : to.open ? { stroke: grey + "66", "stroke-dasharray": "3 5" } : { stroke: color(to) + "66" });
    edgeLayer.append(path);
    let label;
    if (e.cross && e.value && !named.has(e.to + "\n" + e.value)) { // one value reaching one node is named once
      named.add(e.to + "\n" + e.value);
      label = sv("text");
      label.textContent = "⚡ " + short(e.value);
      labelLayer.append(label);
    }
    return { e, path, label };
  });
  const nodeLayer = sv("g");
  nodeEls = new Map();
  for (const n of shown) {
    const r = n.open ? 8 : Math.min(28, 8 + 3 * Math.sqrt(n.findings));
    const g = sv("g", { class: n.legacy ? "gn legacy" : "gn", "data-id": n.id });
    g.append(n.open ? sv("circle", { r, fill: "#1e1e2e", stroke: grey, "stroke-width": "1.5", "stroke-dasharray": "3 3" })
      : n.missing ? sv("circle", { r, fill: "#45475a", stroke: grey, "stroke-width": "1.5" })
        : sv("circle", { r, fill: color(n), filter: "url(#glow)" }));
    g.append(sv("circle", { r: r + 8, class: "ring", visibility: n.id === selected ? "visible" : "hidden" }));
    const text = sv("text", { y: r + 16, "text-anchor": "middle", "font-size": n.open ? 11 : 12,
      fill: n.open || n.missing ? grey : n.parent ? color(n) : "#cdd6f4" });
    text.textContent = short(n.label);
    const title = sv("title");
    title.textContent = n.label;
    g.append(text, title);
    nodeLayer.append(g);
    nodeEls.set(n.id, g);
  }
  world.replaceChildren(edgeLayer, nodeLayer, labelLayer, pendingLayer);
  if (!view.moved) center();
  heat(fresh ? 1 : 0.2);
}

function renderPending() {
  pendingLayer.replaceChildren();
  for (const run of pending.values()) {
    const g = sv("g", { class: "pending" });
    run.g = g;
    const text = sv("text", { y: 34, "text-anchor": "middle", "font-size": 11, fill: "#cba6f7" });
    text.textContent = short(run.q);
    g.append(sv("circle", { r: 14 }), text);
    pendingLayer.append(g);
  }
  const runsPill = $("#runs");
  runsPill.hidden = !pending.size;
  runsPill.textContent = pending.size ? `⟳ ${w("p.digging")} ` + [...pending.values()].map((r) => `${short(r.q)} ${r.done}/${r.total || "?"}`).join(" · ") : "";
  draw();
}

// The layout: nodes push each other away, edges pull like springs, a weak pull keeps it centred.
// It cools down over about 300 ticks and stops until the next change.
let alpha = 0;
let frame = 0;
function heat(a) {
  alpha = Math.max(alpha, a);
  if (!frame) frame = requestAnimationFrame(loop);
}

function loop() {
  for (let i = 0; i < 3 && alpha > 0.005; i++) {
    tick();
    alpha *= 0.98;
  }
  draw();
  frame = alpha > 0.005 ? requestAnimationFrame(loop) : 0;
}

function tick() {
  const ps = shown.map((n) => pos.get(n.id));
  // ponytail: O(n²) repulsion, fine for a few hundred nodes; a quadtree past that
  for (let i = 0; i < ps.length; i++) {
    for (let j = i + 1; j < ps.length; j++) {
      const a = ps[i], b = ps[j];
      let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
      if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
      const f = (900 * alpha) / d2;
      a.vx -= dx * f; a.vy -= dy * f;
      b.vx += dx * f; b.vy += dy * f;
    }
  }
  for (const { e } of links) {
    const a = pos.get(e.from), b = pos.get(e.to);
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
    const s = ((e.cross ? 0.02 : 0.08) * (d - (e.cross ? 160 : 90)) * alpha) / d;
    a.vx += dx * s; a.vy += dy * s;
    b.vx -= dx * s; b.vy -= dy * s;
  }
  for (const p of ps) {
    if (p.fixed) { p.vx = p.vy = 0; continue; }
    p.vx -= p.x * 0.01 * alpha;
    p.vy -= p.y * 0.01 * alpha;
    p.x += p.vx;
    p.y += p.vy;
    p.vx *= 0.6;
    p.vy *= 0.6;
  }
}

function draw() {
  for (const { e, path, label } of links) {
    const a = pos.get(e.from), b = pos.get(e.to);
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    const cx = mx - (b.y - a.y) * 0.15, cy = my + (b.x - a.x) * 0.15; // a slight curve, like a drawn line
    path.setAttribute("d", `M${a.x} ${a.y} Q${cx} ${cy} ${b.x} ${b.y}`);
    if (label) {
      label.setAttribute("x", (mx + cx) / 2);
      label.setAttribute("y", (my + cy) / 2 - 6);
    }
  }
  for (const [id, g] of nodeEls) {
    const p = pos.get(id);
    g.setAttribute("transform", `translate(${p.x} ${p.y})`);
  }
  let i = 0;
  for (const run of pending.values()) {
    const p = pos.get(run.parent) ?? { x: 0, y: 0 };
    const turn = i++ * 2.4; // several digs at one parent fan out around it
    run.g?.setAttribute("transform", `translate(${p.x + Math.cos(turn) * 46} ${p.y + Math.sin(turn) * 46})`);
  }
}

function setView() {
  const t = `translate(${view.x} ${view.y}) scale(${view.k})`;
  world.setAttribute("transform", t);
  $("#grid").setAttribute("patternTransform", t);
}

function center() {
  view.x = svg.clientWidth / 2;
  view.y = svg.clientHeight / 2;
  setView();
}

function toWorld(ev) {
  const r = svg.getBoundingClientRect();
  return { x: (ev.clientX - r.left - view.x) / view.k, y: (ev.clientY - r.top - view.y) / view.k };
}

let drag = null;
svg.addEventListener("pointerdown", (ev) => {
  if (ev.button !== 0) return;
  drag = { id: ev.target.closest(".gn")?.dataset.id, x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y, moved: false };
  svg.setPointerCapture(ev.pointerId);
});
svg.addEventListener("pointermove", (ev) => {
  if (!drag) return;
  const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
  if (!drag.moved && Math.hypot(dx, dy) < 4) return; // a click, not a drag
  drag.moved = true;
  if (drag.id) {
    const p = pos.get(drag.id);
    Object.assign(p, toWorld(ev), { fixed: true }); // a moved node stays where it was put
    heat(0.3);
    draw();
    return;
  }
  svg.classList.add("panning");
  view.x = drag.vx + dx;
  view.y = drag.vy + dy;
  view.moved = true;
  setView();
});
const release = (click) => {
  if (click && drag && !drag.moved) select(drag.id ?? "");
  drag = null;
  svg.classList.remove("panning");
};
svg.addEventListener("pointerup", () => release(true));
svg.addEventListener("pointercancel", () => release(false));
svg.addEventListener("wheel", (ev) => {
  ev.preventDefault();
  const k = Math.min(4, Math.max(0.2, view.k * Math.exp(-ev.deltaY * 0.0015)));
  const r = svg.getBoundingClientRect();
  const mx = ev.clientX - r.left, my = ev.clientY - r.top;
  view.x = mx - ((mx - view.x) * k) / view.k; // zoom around the pointer
  view.y = my - ((my - view.y) * k) / view.k;
  view.k = k;
  view.moved = true;
  setView();
}, { passive: false });
addEventListener("resize", () => { if (!view.moved) center(); });

function select(id) {
  selected = byId.has(id) ? id : "";
  for (const b of document.querySelectorAll(".node")) b.classList.toggle("sel", b.dataset.id === selected);
  for (const [nid, g] of nodeEls) g.querySelector(".ring").setAttribute("visibility", nid === selected ? "visible" : "hidden");
  renderInspector();
}

function when(at) {
  return new Date(at).toLocaleString(lang === "en" ? "en-GB" : "uk-UA", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

// actions are the buttons of an open lead: dig it, or put it aside as not mine and back.
function actions(n) {
  const row = el("div", "row");
  if (n.not_mine) {
    row.append(button(w("p.restore"), "btn", () => load(`/project/${pid}/notmine`, { key: keyOf(n) })));
    return row;
  }
  if (n.open) {
    const dig = button(w("p.dig"), "btn pri", () => digLead(n));
    dig.disabled = digging(n);
    if (dig.disabled) dig.textContent = w("p.digging");
    row.append(dig, button(w("p.notmine"), "btn ghost", () => load(`/project/${pid}/notmine`, { key: keyOf(n), on: "1" })));
  }
  return row;
}

function renderInspector() {
  stale = false;
  const head = $("#inspHead"), body = $("#insp");
  const n = byId.get(selected);
  if (!n) {
    head.replaceChildren(el("span", "t", w("p.inspect")));
    body.replaceChildren(el("p", "dim", w("p.pick")));
    return;
  }
  head.replaceChildren(el("i", "dot " + (n.open ? "d-open" : "d-" + n.kind)), el("span", "t", n.label));
  if (n.at) head.append(el("span", "k", `${w("p.scan")} ${when(n.at)}`));
  const out = [];
  const parent = byId.get(n.parent);
  if (parent || n.why) {
    const p = el("p", "where");
    if (parent) p.append(w("p.from") + " ", button(parent.label, "link", () => select(parent.id)), n.why ? " → " : "");
    if (n.why) p.append(n.why);
    out.push(p);
  }
  const tags = el("div", "row");
  for (const [on, key] of [[n.open, "p.open"], [n.legacy, "p.legacy"], [n.missing, "p.missing"], [n.not_mine, "p.notmine"]]) {
    if (on) tags.append(el("span", "tag", w(key)));
  }
  if (!n.open && !n.missing) tags.append(el("span", "done", `✓ ${n.findings} ${w("p.findings")}`));
  out.push(tags);
  if (n.summary?.length) {
    const kv = el("div", "kv");
    for (const line of n.summary) {
      const i = line.indexOf(": ");
      kv.append(el("div", "", i > 0 ? line.slice(0, i) : ""), el("div", "", i > 0 ? line.slice(i + 2) : line));
    }
    out.push(kv);
  }
  if (n.scan) {
    const a = el("a", "btn", w("p.report") + " →");
    a.href = `/report/${encodeURIComponent(n.scan)}`;
    const row = el("div", "row");
    row.append(a);
    out.push(row);
  }
  if (n.open || n.not_mine) out.push(actions(n));

  const kids = graph.nodes.filter((c) => c.parent === n.id);
  const crosses = graph.edges.filter((e) => e.cross && (e.from === n.id || e.to === n.id));
  if (kids.length || crosses.length) out.push(el("h4", "", w("p.leads")));
  for (const c of kids) {
    const card = el("div", "lead");
    card.append(button(c.label, "link v", () => select(c.id)));
    if (c.why) card.append(el("div", "from", c.why));
    if (c.open || c.not_mine) card.append(actions(c));
    else {
      const row = el("div", "row");
      row.append(el("span", "done", c.missing ? w("p.missing") : `✓ ${w("p.checked")} · ${c.findings}`));
      card.append(row);
    }
    out.push(card);
  }
  for (const e of crosses) {
    // From this side the value was checked elsewhere: name the scan it grew from there, not the value again.
    const to = byId.get(e.to);
    const other = e.from === n.id ? byId.get(to?.parent) ?? to : byId.get(e.from);
    if (!other) continue;
    const card = el("div", "lead");
    card.append(el("div", "v", e.value || other.label));
    const row = el("div", "row");
    row.append(el("span", "cross", `⚡ ${w("p.also")}`), button(other.label, "link", () => select(other.id)));
    card.append(row);
    out.push(card);
  }

  out.push(el("h4", "", w("p.note")));
  const note = el("textarea", "note");
  note.value = n.note ?? "";
  note.maxLength = 2000;
  note.setAttribute("aria-label", w("p.note"));
  note.addEventListener("blur", () => {
    if (note.value.trim() !== (n.note ?? "")) load(`/project/${pid}/note`, { node: n.id, text: note.value.trim() });
    else if (stale) setTimeout(() => { if (!document.activeElement?.matches("textarea.note")) renderInspector(); }); // a dig ended meanwhile
  });
  out.push(note);
  body.replaceChildren(...out);
}

// The scan grows from parent (default: the scan the lead node hangs under); the server takes its options.
function digLead(n, parent = n.parent) {
  if (!n.open || n.not_mine || digging(n)) return;
  scan(n.label, n.kind, parent, n.id);
}

// scan runs one check in the project and follows its stream; several may run at once.
// options apply to a root scan only; the main page has Extended on by default.
async function scan(q, type, parent = "", lead = "", options = { extended: "1" }) {
  const id = ++runs;
  const run = { q, parent, lead, total: 0, done: 0 };
  pending.set(id, run);
  renderPending();
  if (byId.has(selected)) renderInspector();
  let report = "";
  try {
    const res = await fetch("/run", { method: "POST", body: new URLSearchParams({ q, type, project: pid, parent, lead, ...options }) });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let rest = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const lines = (rest + value).split("\n");
      rest = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        const e = JSON.parse(line);
        if (e.start) run.total += e.start.length;
        if (e.result) run.done++;
        if (e.error) say(`${w("p.error")}: ${e.error}`);
        if (e.done) report = e.done;
      }
      renderPending();
    }
  } catch (err) {
    say(`${w("p.error")}: ${err.message}`);
  }
  pending.delete(id);
  renderPending();
  const ok = await load();
  if (document.activeElement?.matches("textarea.note")) return void (stale = true); // a note being typed stays put
  if (ok) select(report || selected);
  else renderInspector(); // the dig button must not stay "digging"
}

addEventListener("beforeunload", (ev) => { if (pending.size) ev.preventDefault(); }); // leaving stops the checks

$("#scan").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const form = ev.target.elements;
  if (!form.q.value.trim()) return;
  scan(form.q.value.trim(), form.type.value);
  form.q.value = "";
});

addEventListener("keydown", (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.target.closest?.("input, textarea, select")) return;
  if (ev.key === "/") { ev.preventDefault(); $("#q").focus(); }
  else if (ev.key === "g") svg.focus();
  else if (ev.key === "d") { const n = byId.get(selected); if (n) digLead(n); }
  else if (ev.key === "Escape") select("");
});

// The pane in use glows.
const panes = [...document.querySelectorAll(".pane")];
for (const pane of panes) {
  const focus = () => { for (const p of panes) p.classList.toggle("focus", p === pane); };
  pane.addEventListener("focusin", focus);
  pane.addEventListener("pointerdown", focus);
}

(async () => {
  // A dig from a report or a new project with a value starts its scan once; a reload must not repeat it.
  const params = new URLSearchParams(location.search);
  if (params.has("dig") || params.has("run")) history.replaceState(null, "", location.pathname);
  if (!(await load())) return;
  if (params.has("dig")) {
    const key = params.get("dig"), from = params.get("from");
    const lead = graph.nodes.find((n) => n.open && n.id === key); // one node per key, under the first scan having it
    if (lead) {
      select(lead.id);
      digLead(lead, from);
    } else select(graph.nodes.find((n) => keyOf(n) === key)?.id ?? from); // already checked
  } else if (params.get("run") === "1" && params.get("q")) scan(params.get("q"), params.get("type") ?? "", "", "", { extended: params.get("extended") ?? "", exact: params.get("exact") ?? "" });
})();
