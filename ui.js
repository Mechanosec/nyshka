"use strict";
const $ = (selector) => document.querySelector(selector);

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

for (const form of document.querySelectorAll("form[data-confirm]")) {
  form.addEventListener("submit", (event) => {
    if (!confirm(form.dataset.confirm)) event.preventDefault();
  });
}

// guessKind roughly repeats the server's detection, only to show the user what it will be.
function guessKind(raw) {
  let s = raw.trim();
  if (s.includes("://")) { try { s = new URL(s).hostname; } catch { /* the server will say */ } }
  if (!s) return "";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || (s.includes(":") && /^[0-9a-f:.]+$/i.test(s))) return "ip";
  if (s.includes("@")) return "email";
  if (/^([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71}|0x[0-9a-fA-F]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|([a-z0-9-]+\.)+eth)$/i.test(s)) return "wallet";
  if (s.startsWith("+") || /^(0[0-9]{9}|380[0-9]{9})$/.test(s.replace(/[\s()-]/g, ""))) return "phone";
  if (s.includes(".")) return "domain";
  return /^\d+$/.test(s) ? "" : "nick";
}

const run = $("#run");
if (run) {
  let controller, timer, began, firstSeed, deep, leadsAt;
  const waiting = new Map(); // "seed\nsource" -> {at: start time, limit: ms the source may take}
  const shown = new Set(); // rows already on the page: partial results come again at the end
  let total = 0;
  const totals = { main: 0, leads: 0 }; // the entered value, then the leads found for it (a second step)
  let failed = [];
  const sections = new Map([...document.querySelectorAll("details.live")].map((d) => [d.dataset.sec, d]));

  const kindText = (value) => [...run.elements.type.options].find((o) => o.value === value)?.textContent ?? value;
  const showKind = () => {
    const chosen = run.elements.type.value;
    const guess = guessKind(run.elements.q.value);
    $("#kind").textContent = chosen ? `Тип: ${kindText(chosen)} (вибрано вручну)`
      : guess ? `Тип: ${kindText(guess)} (визначено автоматично, можна змінити)`
      : run.elements.q.value.trim() ? "Тип не визначено: номер почни з +, для ніка вибери тип «нік»" : "";
  };
  run.elements.q.addEventListener("input", showKind);
  run.elements.type.addEventListener("change", showKind);
  for (const button of document.querySelectorAll("button.example")) {
    button.addEventListener("click", () => {
      run.elements.q.value = button.dataset.q;
      run.elements.type.value = button.dataset.type ?? "";
      showKind();
      run.elements.q.focus();
    });
  }

  const show = (text) => { $("#status").textContent = text; };
  const warn = (event) => event.preventDefault(); // leaving the page stops the check
  const busy = (on) => {
    $("#start").disabled = on;
    $("#stop").hidden = !on;
    clearInterval(timer);
    if (on) { addEventListener("beforeunload", warn); timer = setInterval(update, 1000); }
    else removeEventListener("beforeunload", warn);
  };
  const seconds = (ms) => Math.round(ms / 1000);

  const update = () => {
    if (!total) { $("#done").textContent = ""; $("#slow").textContent = ""; return; }
    // The time is told per step: the leads are found only at the end of the first one,
    // so a bound for the whole check cannot be known until then.
    const step = totals.leads ? "leads" : "main";
    const now = [...waiting.values()].filter((w) => w.step === step);
    const stepTotal = totals[step];
    const done = stepTotal - now.length;
    $("#progress").max = stepTotal || 1;
    $("#progress").value = done;
    const elapsed = Date.now() - began;
    const from = step === "leads" ? leadsAt : began;
    let text = deep ? (step === "main" ? "Крок 1 із 2, саме значення" : "Крок 2 із 2, знайдені зачіпки") + " · " : "";
    text += `готово ${done} із ${stepTotal} · минуло ${seconds(elapsed)} с`;
    if (now.length) {
      // Each source stops at its own time limit, so the slowest one bounds the wait.
      // While sources still queue (8 run at once) the pace of the finished ones is a better guess.
      const bound = Math.max(...now.map((w) => w.at + w.limit - Date.now()));
      const pace = done >= 3 ? (Date.now() - from) / done * now.length : 0;
      const left = seconds(Math.max(1000, now.length > 8 ? Math.max(pace, bound) : bound));
      text += ` · ${now.length > 8 ? "орієнтовно ще" : "ще не довше ніж"} ${left >= 90 ? `${Math.ceil(left / 60)} хв` : `${left} с`}`;
      if (deep && step === "main") text += ", потім перевірка знайдених зачіпок";
    }
    text = text[0].toUpperCase() + text.slice(1);
    $("#done").textContent = text;
    const slow = [...waiting].filter(([, w]) => Date.now() - w.at > 8000).sort((a, b) => a[1].at - b[1].at);
    $("#slow").textContent = slow.length ? `Довго відповідають: ${slow.slice(0, 5).map(([key, w]) => `${key.split("\n")[1]} (${seconds(Date.now() - w.at)} с)`).join(", ")}${slow.length > 5 ? ` і ще ${slow.length - 5}` : ""}` : "";
  };

  const level = (fact) => {
    const span = document.createElement("span");
    span.className = `lvl ${fact ? "fact" : "guess"}`;
    span.textContent = fact ? "факт" : "гіпотеза";
    return span;
  };
  const link = (href, text, className) => {
    const a = document.createElement("a");
    a.href = href; // the server lets through only http and https
    a.rel = "noreferrer noopener";
    a.target = "_blank";
    a.textContent = text;
    if (className) a.className = className;
    return a;
  };
  const marks = { variant: ["≈ варіант", "≈"], lead: ["→ через зачіпку", "→"], mention: ["~ згадка", "~"] };
  const mark = (match, short) => {
    const span = document.createElement("span");
    span.className = `m m-${match}`;
    span.textContent = marks[match][short ? 1 : 0];
    if (short) span.title = marks[match][0];
    return span;
  };
  const addRow = (seed, row) => {
    const key = [seed, row.source, row.type, row.value, row.link].join("\n");
    if (shown.has(key)) return;
    shown.add(key);
    const sec = sections.get(row.section) ?? sections.get("other");
    sec.hidden = false;
    const n = sec.dataset;
    n.facts = +(n.facts ?? 0) + (row.fact ? 1 : 0);
    n.guesses = +(n.guesses ?? 0) + (row.fact ? 0 : 1);
    sec.querySelector(".count").textContent = [+n.facts && `фактів ${n.facts}`, +n.guesses && `гіпотез ${n.guesses}`].filter(Boolean).join(" · ");
    const from = seed === firstSeed ? row.source : `${row.source} · для ${seed}`;
    if (row.chip) {
      const chips = sec.querySelector(".chips");
      chips.hidden = false;
      const a = link(row.link, row.value, `chip ${row.fact ? "fact" : "guess"}`);
      a.title = `${row.link} · ${from}`;
      if (marks[row.match]) a.prepend(mark(row.match, true));
      a.append(level(row.fact));
      const li = document.createElement("li");
      li.append(a);
      chips.append(li);
      return;
    }
    const tr = document.createElement("tr");
    const value = cell(row.value, "value");
    if (row.link) {
      const a = link(row.link, row.link, "open");
      if (row.link === row.value) value.replaceChildren(a);
      else value.append(document.createElement("br"), a);
    }
    const lvl = cell("");
    lvl.append(level(row.fact));
    const type = cell(row.type, "type");
    if (marks[row.match]) type.append(" ", mark(row.match));
    tr.append(type, value, lvl, cell(from));
    sec.querySelector(".wrap").hidden = false;
    sec.querySelector("tbody").append(tr);
  };

  const handle = (event) => {
    if (event.error) throw new Error(event.error);
    if (event.done) { busy(false); location.assign(`/report/${event.done}`); return; }
    if (event.start) {
      firstSeed ??= event.seed;
      const step = event.seed === firstSeed ? "main" : "leads";
      if (step === "leads" && !totals.leads) leadsAt = Date.now();
      event.start.forEach((name, i) => waiting.set(`${event.seed}\n${name}`, { at: Date.now(), limit: (event.limits?.[i] ?? 15) * 1000, step }));
      total += event.start.length;
      totals[step] += event.start.length;
      show(`Перевіряю: ${event.seed} (${event.kind})`);
    } else if (event.partial) {
      for (const row of event.rows) addRow(event.seed, row);
    } else {
      waiting.delete(`${event.seed}\n${event.result.name}`);
      if (event.result.status === "failed") {
        failed.push(event.result.name);
        $("#failed").textContent = `Не відповіли: ${failed.join(", ")}. Причини будуть у звіті, у «Стан джерел».`;
      }
      for (const row of event.rows) addRow(event.seed, row);
    }
    update();
  };

  const start = async () => {
    controller = new AbortController();
    waiting.clear();
    shown.clear();
    total = 0;
    failed = [];
    firstSeed = undefined;
    totals.main = totals.leads = 0;
    deep = run.elements.deep?.checked ?? false;
    began = Date.now();
    $("#failed").textContent = "";
    for (const sec of sections.values()) {
      sec.hidden = true;
      delete sec.dataset.facts;
      delete sec.dataset.guesses;
      sec.querySelector(".chips").replaceChildren();
      sec.querySelector(".chips").hidden = true;
      sec.querySelector("tbody").replaceChildren();
      sec.querySelector(".wrap").hidden = true;
    }
    $("#live").hidden = false;
    show("Починаю…");
    update();
    busy(true);
    try {
      const response = await fetch("/run", { method: "POST", body: new URLSearchParams(new FormData(run)), signal: controller.signal });
      if (!response.ok) {
        const text = await response.text();
        let message = text;
        try { message = JSON.parse(text).error; } catch { /* plain text */ }
        throw new Error(message);
      }
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      let finished = false;
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value;
        const lines = buffer.split("\n");
        buffer = lines.pop();
        for (const line of lines) {
          const event = JSON.parse(line);
          if (event.done) finished = true;
          handle(event);
        }
      }
      if (!finished) throw new Error("nyshka зупинилася, перевірку не завершено");
    } catch (error) {
      show(error.name === "AbortError" ? "Зупинено, звіт не збережено." : `Помилка: ${error.message}`);
      waiting.clear();
      $("#slow").textContent = "";
    } finally {
      busy(false);
    }
  };

  run.addEventListener("submit", (event) => { event.preventDefault(); start(); });
  $("#stop").addEventListener("click", () => controller.abort());

  const query = new URLSearchParams(location.search);
  if (query.has("q")) {
    run.elements.q.value = query.get("q");
    run.elements.type.value = query.get("type") ?? "";
    history.replaceState(null, "", "/"); // a reload must not repeat the check
    if (query.get("go")) start();
  }
  showKind();
}

const custom = $("#custom");
if (custom) {
  const post = async (path) => {
    $("#customError").textContent = "";
    const response = await fetch(path, { method: "POST", body: new URLSearchParams(new FormData(custom)) });
    const text = await response.text();
    let data;
    try { data = JSON.parse(text); } catch { throw new Error(text || "nyshka не відповіла"); }
    if (!response.ok) throw new Error(data.error);
    return data;
  };
  const guarded = (button, action) => async (event) => {
    event.preventDefault();
    button.disabled = true;
    try { await action(); } catch (error) { $("#customError").textContent = error.message; } finally { button.disabled = false; }
  };

  custom.addEventListener("submit", guarded($("#try"), async () => {
    const samples = await post("/services/try");
    $("#samples").replaceChildren(...samples.map(({ path, sample }) => {
      const tr = document.createElement("tr");
      const name = cell("");
      const code = document.createElement("code");
      code.textContent = path;
      const hidden = document.createElement("input");
      hidden.type = "hidden";
      hidden.name = "path";
      hidden.value = path;
      name.append(code, hidden);
      const label = document.createElement("input");
      label.className = "field";
      label.name = "label";
      label.setAttribute("list", "types");
      label.setAttribute("aria-label", `Підпис для ${path}`);
      label.addEventListener("keydown", (event) => { if (event.key === "Enter") event.preventDefault(); }); // Enter would repeat the trial and clear the labels
      const last = cell("");
      last.append(label);
      tr.append(name, cell(sample, "value"), last);
      return tr;
    }));
    $("#pick").hidden = false;
  }));
  $("#save").addEventListener("click", guarded($("#save"), async () => {
    await post("/services");
    location.assign("/services");
  }));
}
