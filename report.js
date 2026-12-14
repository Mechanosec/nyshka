"use strict";
const rows = [...document.querySelectorAll("tbody tr")];
const input = document.querySelector("#search");
const count = document.querySelector("#count");

function filter() {
  const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const row of rows) {
    const text = row.textContent.toLowerCase();
    row.hidden = !words.every((w) => text.includes(w));
    if (!row.hidden) shown++;
  }
  count.textContent = words.length ? `Показано ${shown} із ${rows.length}` : "";
}

if (rows.length) {
  document.querySelector("#tools").hidden = false;
  input.addEventListener("input", filter);
  filter(); // the browser may restore the text after a reload
}

const collator = new Intl.Collator("uk", { numeric: true });
for (const button of document.querySelectorAll("th button")) {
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
