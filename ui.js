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

const run = $("#run");
if (run) {
  let controller;
  const waiting = new Set();
  let total = 0;
  let failed = [];

  const show = (text) => { $("#status").textContent = text; };
  const warn = (event) => event.preventDefault(); // leaving the page stops the check
  const busy = (on) => {
    $("#start").disabled = on;
    $("#stop").hidden = !on;
    if (on) addEventListener("beforeunload", warn);
    else removeEventListener("beforeunload", warn);
  };

  const update = () => {
    $("#progress").max = total || 1;
    $("#progress").value = total - waiting.size;
    const names = [...waiting].map((key) => key.split("\n")[1]);
    $("#waiting").textContent = names.length ? `Чекаю: ${names.slice(0, 8).join(", ")}${names.length > 8 ? ` і ще ${names.length - 8}` : ""}` : "";
  };

  const handle = (event) => {
    if (event.error) throw new Error(event.error);
    if (event.done) { busy(false); location.assign(`/report/${event.done}`); return; }
    if (event.start) {
      for (const name of event.start) waiting.add(`${event.seed}\n${name}`);
      total += event.start.length;
      show(`Перевіряю: ${event.seed} (${event.kind})`);
    } else {
      waiting.delete(`${event.seed}\n${event.result.name}`);
      if (event.result.status === "failed") {
        failed.push(`${event.result.name} (${event.result.reason})`);
        $("#failed").textContent = `Не вдалося перевірити: ${failed.join(", ")}`;
      }
      for (const row of event.rows) {
        const tr = document.createElement("tr");
        const value = cell(row.value, "value");
        if (row.link) {
          const a = document.createElement("a");
          a.href = row.link; // the server lets through only http and https
          a.rel = "noreferrer noopener";
          a.target = "_blank";
          a.textContent = row.link;
          if (row.link === row.value) value.replaceChildren(a);
          else value.append(document.createElement("br"), a);
        }
        tr.append(cell(row.type), value, cell(row.fact ? "факт" : "гіпотеза", row.fact ? "fact" : "guess"), cell(row.source));
        $("#rows").append(tr);
      }
    }
    update();
  };

  const start = async () => {
    controller = new AbortController();
    waiting.clear();
    total = 0;
    failed = [];
    $("#failed").textContent = "";
    $("#rows").replaceChildren();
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
      $("#waiting").textContent = "";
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
