# Projects, Leads and the Graph Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scans in `nyshka ui` stop checking leads by themselves. The user digs a lead by hand, and the new scan stays linked to where it came from inside a project. A project page shows the scans and leads as a tree, an Obsidian-like graph and a node inspector, in Ukrainian and English.

**Architecture:** Reports stay in `history/*.json`. A project is one more file, `projects/<id>.json`, holding the scan tree (report id, parent id, the lead it came from), "not mine" keys and notes. The graph, lead states and matches between scans are computed on the server from the project and its reports (pure functions, unit-tested), and served as JSON to a vanilla-JS page that draws SVG. Translation is a Go dictionary used by templates and handed to the page script.

**Tech Stack:** Go stdlib (`net/http`, `html/template`, `embed`), vanilla JS, SVG, CSS. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-18-projects-and-leads-design.md`. Approved mockup: `.superpowers/brainstorm/924440-1797602836/content/project-riced-v3.html` (gitignored, local only).

## Global Constraints

- Go stdlib plus `github.com/nyaruka/phonenumbers` only. No CDN, external fonts or scripts. Everything works offline.
- Failing test first for every Go change.
- Before every commit: `gofmt -l .` prints nothing, `go vet ./...`, `go vet -tags live .`, `go test -race ./...` pass.
- Commits go to `main`, short messages ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Text from sources is untrusted: html/template escaping and `textContent` only, never `innerHTML` with data.
- UI protection stays: random host, session cookie, refusal of cross-site requests, CSP `default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'`. New scripts and styles are served from `'self'`, no inline script or style on UI pages.
- The saved HTML file of a report (`/report/{id}/export`, `RenderHTML`) does not change in this plan: no dig buttons, no panel.
- The CLI (`nyshka --deep`) and `Report.Deeper` stay as they are.
- No personal data in tests, commits or docs: use `example-shop.ua`, `+380445550100`, `owner@example.com`, `exampleshop`.
- Old reports keep opening, and old reports with `Deeper` show those sub-reports as checked, read-only child nodes.
- Languages: `uk` (default) and `en`, cookie `nyshka_lang`.

## Review Focus

1. A report in a project is deleted from history: the project page still opens and shows that node as "report deleted", its children stay attached. (Task 3 test `TestGraphMissingReport`.)
2. The same value in different spellings (`+380 44 555 01 00` vs `0445550100`, `Owner@Example.com` vs `owner@example.com`) is one lead and one match. (Task 3 test `TestLeadKeyNormalizes`.)
3. Dig from a report that belongs to no project creates exactly one project even if clicked twice quickly, and a second dig from the same report reuses it. (Task 4 test `TestDigReusesProject`.)
4. `back` in the language switch cannot redirect off-site (`//evil.example`, `https://…`, `/\evil`). (Task 2 test `TestLangBackStaysLocal`.)
5. A note or project name with HTML (`<img src=x onerror=…>`) shows as text in the tree, graph and inspector. (Task 6 manual check plus Task 4 test `TestProjectNameEscaped` on the list page.)

---

### Task 1: Save scan options, drop automatic dig from the UI

**Files:**
- Modify: `model.go` (Report), `server.go` (`run`), `ui.html.tmpl` (search form), `ui.js` (deep step)
- Test: `server_test.go`

**Interfaces:**
- Produces: `type ScanOptions struct { Extended bool \`json:"extended"\`; Exact bool \`json:"exact"\` }`; `Report.Options *ScanOptions \`json:"options,omitempty"\`` (nil in old reports).

- [ ] **Step 1: Failing test** `TestRunSavesOptionsAndNeverDigs`: POST `/run` with `q=example-shop.ua`, `type=domain`, `exact=1`, `deep=1`; read the `done` id from the NDJSON; `LoadReport(id)` has `Options == &ScanOptions{Extended:false, Exact:true}` and `len(Deeper) == 0`. GET `/` does not contain `name="deep"`.
- [ ] **Step 2:** `go test -run TestRunSavesOptionsAndNeverDigs .` fails.
- [ ] **Step 3:** In `run` set `report.Options` from the form; delete the `deep` branch. Remove the "Перевірити й знайдені зачіпки" option and its hint from the search form. In `ui.js` remove the two-step progress (`deep`, `leadsAt`, step texts); progress shows one step.
- [ ] **Step 4:** Test passes; all checks green.
- [ ] **Step 5:** Commit `feat: a scan saves its options and no longer checks leads by itself`.

### Task 2: Language switch and dictionary

**Files:**
- Create: `i18n.go`, `i18n_test.go`
- Modify: `server.go` (route, `page` data, template funcs), `ui.html.tmpl` (`top`, `nav`)

**Interfaces:**
- Produces:
  - `func langOf(r *http.Request) string` returns `"en"` when cookie `nyshka_lang` is `en`, else `"uk"`.
  - `func tr(lang, key string) string` looks up `words`, falls back to Ukrainian, then to the key itself.
  - `var words = map[string][2]string{key: {uk, en}}`. Keys are short dotted ids, e.g. `"nav.projects"`.
  - `func wordsFor(lang string, prefix string) map[string]string` returns every key under a prefix, for page scripts.
  - Template func `t` (`{{t .Lang "nav.projects"}}`), and `page(...)` data gains `"Lang"`.
  - Route `POST /lang` with `to` (`uk`|`en`) and `back` (local path): sets the cookie (`Path=/`, `HttpOnly`, `SameSite=Strict`, one year), 303 to `back`.

- [ ] **Step 1: Failing tests:**
  - `TestWordsComplete`: every entry has non-empty uk and en.
  - `TestLangSwitch`: POST `/lang` `to=en&back=/projects` → 303 to `/projects` with cookie `nyshka_lang=en`; GET `/` with it has `<html lang="en">`.
  - `TestLangBackStaysLocal`: `back` = `//evil.example`, `https://evil.example/`, `/\evil.example`, `` → redirect to `/`.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement. Accept `back` only if it starts with `/`, the second char is not `/` or `\`. The nav gets a small form with two buttons `UK` / `EN` (current one marked `aria-current`), and a new link `nav.projects` → `/projects`. `top` writes `lang="{{.Lang}}"`. Only the nav and new pages use `t` now; the rest of the UI is a later plan.
- [ ] **Step 4:** Tests pass; all checks green.
- [ ] **Step 5:** Commit `feat: language switch, Ukrainian and English`.

### Task 3: Projects on disk, leads and the graph

**Files:**
- Create: `project.go` (types, store, graph), `project_test.go`

**Interfaces:**
- Consumes: `NextSeeds`, `leadKey(Seed) string`, `origin(*Finding) string`, `summarize`, `label`, `reportID` regexp, `writeJSON`/`readJSON`.
- Produces:
  ```go
  type ProjectScan struct {
      Report string `json:"report"`
      Parent string `json:"parent,omitempty"` // "" for a root
      Lead   *Lead  `json:"lead,omitempty"`   // the parent's lead this scan grew from
  }
  type Project struct {
      ID      string            `json:"id"`
      Name    string            `json:"name"`
      Created time.Time         `json:"created"`
      Scans   []ProjectScan     `json:"scans"`
      NotMine []string          `json:"not_mine,omitempty"` // lead keys
      Notes   map[string]string `json:"notes,omitempty"`    // node id -> note, at most 2000 runes
  }
  func (s *Store) NewProject(name string) (Project, error)          // id like report ids; saved at once
  func (s *Store) LoadProject(id string) (Project, error)           // fs.ErrNotExist for a bad id
  func (s *Store) UpdateProject(id string, change func(*Project) error) (Project, error) // load, change, save under projectMu
  func (s *Store) DeleteProject(id string) error                    // the file only, reports stay
  func (s *Store) Projects() ([]Project, error)                     // newest first
  func (s *Store) ProjectOf(report string) (Project, bool, error)   // ponytail: reads every project, index if slow
  func (s *Store) ReportsOf(p Project) map[string]Report            // missing reports are absent

  type graphNode struct {
      ID       string    `json:"id"`       // report id; report id + "/d1"… for a legacy Deeper report; lead key for an open lead
      Label    string    `json:"label"`
      Kind     Kind      `json:"kind"`
      Scan     string    `json:"scan,omitempty"`   // report to open; "" for an open lead and a legacy node
      Parent   string    `json:"parent,omitempty"` // node id
      Findings int       `json:"findings"`
      Open     bool      `json:"open,omitempty"`    // a lead not checked yet
      Legacy   bool      `json:"legacy,omitempty"`  // from Deeper, read-only
      Missing  bool      `json:"missing,omitempty"` // report deleted from history
      NotMine  bool      `json:"not_mine,omitempty"`
      Why      string    `json:"why,omitempty"`     // origin() of the lead
      Note     string    `json:"note,omitempty"`
      Summary  []string  `json:"summary,omitempty"` // up to 8 lines "label: value", facts first
      At       time.Time `json:"at,omitempty"`
  }
  type graphEdge struct {
      From  string `json:"from"`
      To    string `json:"to"`
      Cross bool   `json:"cross,omitempty"` // the same value in two scans
      Value string `json:"value,omitempty"`
  }
  type projectGraph struct {
      ID, Name string
      Nodes    []graphNode `json:"nodes"`
      Edges    []graphEdge `json:"edges"`
  }
  func buildGraph(p Project, reports map[string]Report) projectGraph

  type leadState struct {
      Seed  Seed
      Key   string
      Why   string
      State string   // "open", "checked", "notmine"
      Scan  string   // the report that checked it
      Total int      // its findings
      Also  []string // seed values of other scans in the project with this key
  }
  func leadStates(r Report, id string, p *Project, reports map[string]Report) []leadState // p == nil: all "open", no Also
  ```
- Graph rules: every scan is a node, edge parent→child. Lead keys of a scan = `leadKey` of each `NextSeeds(r.Seed, r.Findings)` seed (no cut to 5). A key that is some scan's seed is that scan's node; otherwise it is one open-lead node attached to the first scan (in `Scans` order) that has it. Every other scan holding the same key gets a `Cross` edge to that node, unless it is the node's parent. Legacy `Deeper` reports become `Legacy` child nodes and count their seed as checked. `NotMine` marks nodes; the page hides them.

- [ ] **Step 1: Failing tests** (fake data only):
  - `TestProjectStoreRoundTrip`: `NewProject("x")`, `UpdateProject` adds a scan and a note, `LoadProject` returns them; `Projects()` lists it; `LoadProject("../x")` is `fs.ErrNotExist`; `DeleteProject` leaves `history/` untouched.
  - `TestUpdateProjectConcurrent`: 20 goroutines append a scan each; the project ends with 20 scans (run under `-race`).
  - `TestGraphTreeAndLeads`: root `example-shop.ua` with findings phone `+380445550100`, email `owner@example.com`; child scan of the phone with `Lead` set. Graph: 2 scan nodes, edge root→phone scan, one open node `email:owner@example.com` under root, no open node for the phone.
  - `TestGraphCross`: second root `exampleshop` (nick) with finding email `owner@example.com` → one `Cross` edge between the open email node and the `exampleshop` node, `Value == "owner@example.com"`.
  - `TestLeadKeyNormalizes`: findings `+380 44 555 01 00` in one scan and `0445550100` in another produce one node and a cross edge; `Owner@Example.com` and `owner@example.com` likewise.
  - `TestGraphLegacyDeeper`: root report with `Deeper` holding a report for `owner@example.com` → a `Legacy` node, and no open node for that email.
  - `TestGraphMissingReport`: a scan whose report is absent from the map → node `Missing`, label from its `Lead` seed, its child still has it as `Parent`.
  - `TestLeadStates`: without a project all leads are `"open"`; in a project the checked lead is `"checked"` with `Scan` and `Total`, a key in `NotMine` is `"notmine"`, a shared key has `Also == []string{"exampleshop"}`.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement in `project.go`. `projects/` sits next to `history/` in `Store.Data`. `projectMu` is a package `sync.Mutex`; mark it `// ponytail: one process; a file lock if two nyshka ui run at once`. Notes over 2000 runes are cut in `UpdateProject` callers (Task 4), not here.
- [ ] **Step 4:** Tests pass under `-race`; all checks green.
- [ ] **Step 5:** Commit `feat: projects on disk, leads and the graph of scans`.

### Task 4: Project routes and dig

**Files:**
- Modify: `server.go` (routes, `run`, `history`), `store.go` (`Saved` gains `Project, ProjectName string`, filled in `History`), `ui.html.tmpl` (`projects` list page, history column and "move to project" form, "New project" on the search page)
- Test: `server_test.go`

**Interfaces:**
- Consumes: Task 3 store and `buildGraph`, Task 2 `t`/`wordsFor`, Task 1 `ScanOptions`.
- Produces routes:
  - `GET /projects` — list (name, scans count, created; delete button with `data-confirm`). Page `projects`.
  - `POST /projects` — `name`, optional `q`, `type` → create; 303 to `/project/{id}` (plus `?q=…&type=…` when given). Empty name: the `q` value, else `tr(lang,"project.untitled")`.
  - `POST /projects/delete` — `id` → back to `/projects`.
  - `GET /project/{id}` — page `project` (shell only; Task 6 fills it).
  - `GET /project/{id}/graph` — JSON `{"graph": projectGraph, "words": wordsFor(lang,"p."), "serper": <requests this month under the Serper key>}`.
  - `POST /project/{id}/notmine` — `key`, `on` (`1`/empty) → JSON graph.
  - `POST /project/{id}/note` — `node`, `text` (cut to 2000 runes, empty deletes) → JSON graph.
  - `POST /dig` — `from` (report id), `lead` (lead key) → project of `from`, or a new one named after `from`'s seed with `from` as root; 303 to `/project/{pid}?dig={lead}&from={from}`. Holds a server mutex across `ProjectOf` + create so two quick clicks make one project.
  - `POST /history/move` — `id`, `project` (`new` or an id) → adds the report as a root; refuses a report already in a project.
  - `POST /run` gains `project`, `parent`, `lead`: with `parent`, options come from the parent's `Options` when not nil; the parent must belong to `project` (or, with no project, a project is made as in `/dig`). After `SaveReport`, `UpdateProject` appends `ProjectScan{Report:id, Parent:parent, Lead:&lead}` where `lead` is found by key in `NextSeeds(parent)`. The last line becomes `{"done": id, "project": pid}` (`project` only when set).

- [ ] **Step 1: Failing tests:**
  - `TestProjectsPages`: create via POST `/projects`, list shows it, `/project/{id}` 200, `/project/bad` 404, delete removes it.
  - `TestProjectNameEscaped`: name `<img src=x>` appears escaped on `/projects`.
  - `TestRunInProject`: run root with `project=id`, then run with `parent=root&lead=<email key>&project=id`; graph JSON has an edge root→child and the child's `Lead` seed is the email.
  - `TestRunParentOptions`: parent saved with `Exact:true`; dig run without `exact` in the form saves `Exact:true`.
  - `TestDigReusesProject`: two POST `/dig` from the same individual report → one project, both redirects to it.
  - `TestNotMineAndNote`: toggle a key, graph node `NotMine`; note of 3000 runes saved as 2000.
  - `TestHistoryShowsProject`: history row of a project report names the project; `/history/move` into `new` creates a project with it as root.
  - Every new POST without the session cookie, or with `Sec-Fetch-Site: cross-site`, is 403 (extend the existing outsiders test's list).
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement. Project-page strings come from `words` keys `p.*` (both languages); add them as you go.
- [ ] **Step 4:** Tests pass; all checks green.
- [ ] **Step 5:** Commit `feat: projects, digging a lead and linked scans`.

### Task 5: Leads panel in the report page (UI only)

**Files:**
- Modify: `render.go` (`htmlView` takes the lead states when `id != ""`), `report.html.tmpl`, `style.css`, `server.go` (`report` passes project and lang)
- Test: `report_view_test.go`

**Interfaces:**
- Consumes: `leadStates`, `ProjectOf`, `ReportsOf`, `tr`.
- Produces: `func renderHTML(w io.Writer, r Report, id string, ui *uiExtra) error` with `type uiExtra struct { Lang string; Project *Project; Leads []leadState }`; `RenderHTML` passes nil and stays byte-for-byte the same.

- [ ] **Step 1: Failing tests:**
  - `TestReportLeadPanel`: UI render of a report with an email lead shows a form `action="/dig"` with `from` and `lead`, and no "Що перевірити далі" block and no "Це той самий" buttons.
  - `TestReportLeadPanelInProject`: checked lead shows the checked text and a link `/report/{scan}`; `notmine` lead shows struck through; header links `/project/{pid}`.
  - `TestExportUnchanged`: `RenderHTML` of a fixture report equals the output before this task (golden string captured in Step 1 from the current code).
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** In UI mode replace the "Зачіпки" cards and "Що перевірити далі" with an aside "Зачіпки · N" next to the findings (layout from `scan-and-project.html`, part 1): value, `Why`, state; "Копати →" is a POST form to `/dig`; in a project also a "не моє" form to `/project/{pid}/notmine` that returns to the report (add `back` support to that route as in Task 2's rule). Panel strings via `tr(lang, "r.*")`. The report script and its CSP hash stay untouched; if `reportJS` must change, `reportJSHash` is computed from it already.
- [ ] **Step 4:** Tests pass; all checks green.
- [ ] **Step 5:** Commit `feat: leads panel with dig in the report`.

### Task 6: Project page: tree, graph, inspector

**Files:**
- Create: `project.js`, `project.css` (embedded like `ui.js`, routes `GET /project.js`, `GET /project.css`)
- Modify: `ui.html.tmpl` (`project` template: status bar, three panes, search form with hidden `project`), `server.go` (asset routes)
- Test: `server_test.go` (`TestProjectAssets`: both served with the right type; the page links them and has no inline `<script>`/`style=`)

**Interfaces:**
- Consumes: `GET /project/{id}/graph`, `POST /project/{id}/notmine|note`, `POST /run` NDJSON (`done`, `project`, `error`, `result`), `words`.

Look and behaviour follow `project-riced-v3.html`: Catppuccin Mocha palette, monospace stack `"JetBrains Mono","Iosevka","Fira Code",ui-monospace,monospace` (local fonts only), tiled panes with 10 px gaps and 14 px radius, focused pane glow, dotted grid, glowing nodes. No workspace switcher. Status bar: project name, counts (scans · leads · matches), Serper requests this month, key hints.

- [ ] **Step 1:** Failing `TestProjectAssets`; make it pass with the routes and template shell; commit nothing yet.
- [ ] **Step 2:** `project.js` renders, all text through `textContent`/`createElementNS`:
  - **Tree:** roots in scan order, children under parents, open leads dimmed with dashed dot, cross matches with ⚡, "не моє" list struck through at the bottom.
  - **Graph:** SVG; node colour by kind (domain `#89b4fa`, phone `#a6e3a1`, email `#fab387`, nick `#cba6f7`, ip `#94e2d5`, wallet `#f9e2af`), radius `8 + 3·√findings` capped at 28, open leads as dashed rings, legacy nodes at 60 % opacity, missing nodes grey; cross edges pink dashed with a glow; `NotMine` hidden. Force layout in plain JS (repulsion, spring on edges, centering, ~300 ticks then stop; re-run on change). Wheel zooms, drag on empty space pans, drag on a node moves it, click selects.
  - **Inspector:** label, `At`, where it came from (`Why`, parent link), `Summary` lines, "Open report" link, its open child leads with "dig" and "not mine" buttons, the note (textarea, saved on blur).
  - **Dig:** starts `fetch("/run")` with `q`, `type`, `project`, `parent`, `lead`; a pending node pulses at the parent until `done`, then the graph is re-fetched; an `error` line shows in the status bar. Several digs may run at once. On load, `?dig=&from=` (from `/dig`) and `?q=&type=` (from `/projects`) start a run, then `history.replaceState` drops the query so a reload does not repeat it.
  - **Keys:** `/` focuses the search field, `g` focuses the graph, `d` digs the selected open lead, `Esc` clears selection. Ignored while typing in a field.
- [ ] **Step 3: Manual check in the built-in browser** (`go build`, `nyshka ui` with scratch `XDG_*` dirs, fake-safe seed `example-shop.ua` or `kyivstar.ua`): create a project, dig two leads, see a cross edge when one exists, toggle not mine, write a note with `<img src=x onerror=alert(1)>` (shows as text), switch EN/UK, reload with `?dig=` gone, no console errors, no CSP violations. Screenshots at 1600 px and 900 px wide.
- [ ] **Step 4:** All checks green.
- [ ] **Step 5:** Commit `feat: project page with tree, graph and inspector`.

### Task 7: Docs and final pass

**Files:**
- Modify: `README.md`

- [ ] **Step 1:** README: scans no longer dig by themselves; leads panel and "Копати"; projects, the graph, "не моє", notes; where projects are stored (`~/.local/share/nyshka/projects`); UK/EN switch and that the rest of the UI is translated next.
- [ ] **Step 2:** All checks green; `go build` and one live run of `kyivstar.ua` in a project via the UI.
- [ ] **Step 3:** Commit `docs: projects, leads and languages`; push to `origin/main`.
