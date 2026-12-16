"use strict";
// Filters of the report: words, what to show (all, direct, no mentions), sources of mentions,
// and the reader's own verdict on each lead ("same person" or "not them"), kept in this browser.
const $$ = (s) => [...document.querySelectorAll(s)];
const items = $$("tbody tr, .chips li");
const cards = $$("article.lead");
const deeper = $$("div.deeper");
const input = document.querySelector("#search");
const count = document.querySelector("#count");
const page = document.body.dataset.key || "";
let view = "all";
const services = new Set();

const store = {
  get: (key) => { try { return localStorage.getItem(`nyshka|${page}|${key}`); } catch { return null; } },
  set: (key, value) => {
    try { value ? localStorage.setItem(`nyshka|${page}|${key}`, value) : localStorage.removeItem(`nyshka|${page}|${key}`); } catch { /* a saved file may have no storage */ }
  },
};
const verdictOf = (el) => {
  const key = el.closest("[data-key]:not(body)")?.dataset.key;
  return key ? store.get(key) : null;
};

function wanted(el, words, text) {
  const match = el.dataset.match;
  const verdict = verdictOf(el);
  if (verdict === "other") return false;
  if (view === "direct" && match !== "exact" && verdict !== "same") return false;
  if (view === "nomention" && match === "mention") return false;
  if (services.size && match === "mention" && !el.dataset.svc.split("|").some((s) => services.has(s))) return false;
  return words.every((w) => text.includes(w));
}

function apply() {
  const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const item of items) {
    const text = (item.textContent + " " + (item.querySelector("[href]")?.getAttribute("href") ?? "")).toLowerCase();
    item.hidden = !wanted(item, words, text);
    if (!item.hidden) shown++;
  }
  for (const card of cards) {
    const verdict = store.get(card.dataset.key);
    card.classList.toggle("same", verdict === "same");
    card.classList.toggle("other", verdict === "other");
    card.querySelector(".same").ariaPressed = String(verdict === "same");
    card.querySelector(".other").ariaPressed = String(verdict === "other");
    card.querySelector(".other").textContent = verdict === "other" ? "Повернути" : "Не той";
    card.querySelector(".verdict").textContent = verdict === "same" ? " ✓ ти позначив: той самий" : verdict === "other" ? " ✕ ти позначив: не той" : "";
    // A dismissed card stays as one line, so it can be brought back.
    card.hidden = view === "direct" && verdict !== "same" || words.length > 0 && !card.textContent.toLowerCase().includes(words.join(" ")) && verdict !== "other";
  }
  for (const block of deeper) {
    const verdict = store.get(block.dataset.key);
    block.hidden = verdict === "other" || view === "direct" && verdict !== "same";
  }
  const filtering = words.length > 0 || view !== "all" || services.size > 0;
  for (const box of $$("details.sec, details.group")) {
    const any = [...box.querySelectorAll("tbody tr, .chips li")].some((item) => !item.hidden);
    box.hidden = filtering && !any;
    if (words.length && any) box.open = true; // a match inside a closed list must be seen
  }
  count.textContent = filtering ? `Показано ${shown} із ${items.length}` : "";
}

if (items.length || cards.length) {
  document.querySelector("#tools").hidden = false;
  input.addEventListener("input", apply);
  for (const button of $$(".views button")) {
    button.addEventListener("click", () => {
      view = button.dataset.view;
      for (const other of $$(".views button")) other.ariaPressed = String(other === button);
      apply();
    });
  }
  for (const button of $$("button.svc")) {
    button.addEventListener("click", () => {
      const on = button.ariaPressed !== "true";
      button.ariaPressed = String(on);
      on ? services.add(button.dataset.svc) : services.delete(button.dataset.svc);
      apply();
    });
  }
  for (const card of cards) {
    for (const [cls, value] of [["same", "same"], ["other", "other"]]) {
      const button = card.querySelector(`button.${cls}`);
      button.hidden = false;
      button.addEventListener("click", () => {
        store.set(card.dataset.key, store.get(card.dataset.key) === value ? null : value);
        apply();
      });
    }
  }
  apply(); // the browser may restore the text after a reload
}

const collator = new Intl.Collator("uk", { numeric: true });
for (const button of $$("th button")) {
  button.addEventListener("click", () => {
    const th = button.parentElement;
    const body = th.closest("table").tBodies[0];
    const down = th.ariaSort === "ascending";
    for (const other of th.parentElement.cells) other.ariaSort = null;
    th.ariaSort = down ? "descending" : "ascending";
    const key = (row) => row.cells[th.cellIndex].textContent.trim();
    const sorted = [...body.rows].sort((a, b) => collator.compare(key(a), key(b)) * (down ? -1 : 1));
    body.append(...sorted);
  });
}
