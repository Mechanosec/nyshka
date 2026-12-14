# nyshka Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CLI, що приймає домен, IP, нік, email або телефон, опитує відкриті джерела й показує факти та гіпотези з джерелом і часом.

**Architecture:** Один пакет `main`. `seed.go` визначає тип зачіпки, кожне джерело є значенням `Source`, `runner.go` запускає їх паралельно, три рендери (термінал, JSON, HTML) читають один `Report`. Кожен DNS-запис і кожен сайт для ніків є окремим `Source`, тому стан «не вдалося» завжди точний.

**Tech Stack:** Go 1.27, стандартна бібліотека, `github.com/nyaruka/phonenumbers` v1.8.1.

**Spec:** `docs/requirements.md`

## Global Constraints

- Єдина пряма залежність: `github.com/nyaruka/phonenumbers`. Сторонні програми не запускаються.
- `CGO_ENABLED=0`, Linux amd64 та arm64.
- Жодних запитів до сайту цілі, портів, форм входу, реєстрації чи відновлення.
- Тайм-аут на джерело 15 с, для crt.sh і Wayback 30 с. Він охоплює обидві спроби.
- Одна повторна спроба, лише після мережевої помилки, 429 або 5xx.
- Не більше 8 джерел одночасно.
- Ключі: `NYSHKA_SEARCH_KEY`, `NYSHKA_HIBP_KEY`, `NYSHKA_SHODAN_KEY`. Ніколи не потрапляють у вивід, звіти чи помилки.
- Вивід українською, поля JSON англійською.
- Тести працюють без інтернету. Код і коментарі англійською.
- Репозиторій локальний: нічого не пушити без прямого прохання.

## Review Focus

1. Вставлено URL (`https://Example.com/path`) або домен із крапкою в кінці: береться хост у нижньому регістрі (задача 1).
2. Прапорець після зачіпки (`nyshka +380… -o r.html`): стандартний `flag` зупиняється на першому аргументі, тож потрібен повторний розбір (задача 7).
3. Піддомен на вході (`www.example.com`): RDAP знає лише зареєстрований домен, тож на 404 відкидаємо ліву мітку (задача 3).
4. Приватна IP (`192.168.1.1`): зрозуміла помилка й код 2, без запитів (задача 1).
5. Шкідливий текст із джерела (ANSI-коди, `<script>`, `javascript:`): не виконується ні в терміналі, ні в HTML (задача 6).

## Файли

| Файл | Відповідальність |
|---|---|
| `seed.go` | тип і нормалізація зачіпки |
| `model.go` | `Finding`, `Report`, стани, об'єднання дублікатів |
| `client.go` | HTTP: повтор, ліміт тіла, безпечні помилки |
| `runner.go` | паралельний запуск джерел |
| `src_domain.go`, `src_ip.go`, `src_email.go`, `src_phone.go`, `src_search.go` | джерела |
| `src_nick.go`, `sites.json` | перевірка ніків і вбудований список |
| `render.go`, `report.html.tmpl` | термінал, JSON, HTML |
| `main.go`, `build.sh`, `README.md` | CLI, збірка, довідка |

Поруч із кожним `x.go` лежить `x_test.go`.

---

### Task 1: Зачіпка й модель

**Files:** Create: `go.mod`, `.gitignore` (`dist/`, `*.html`), `seed.go`, `model.go`, `seed_test.go`, `model_test.go`

**Interfaces (Produces):**

```go
type Kind string // "domain" "ip" "nick" "email" "phone"
type Seed struct { Kind Kind; Value string }
func ParseSeed(raw string, forced Kind) (Seed, error) // forced == "" => auto

type Level string // "fact" "hypothesis"
type Evidence struct { Source, URL string; At time.Time }
type Finding struct { Type, Value string; Level Level; Evidence []Evidence }
type Status string // "found" "empty" "failed" "skipped"
type SourceResult struct { Name string; Status Status; Reason string }
type Link struct { Title, URL string }
type Report struct {
    Seed Seed; StartedAt time.Time
    Findings []Finding; Sources []SourceResult
    Next []string; SearchLinks []Link
}
func Merge(in []Finding) []Finding
func NextSteps(seed Seed, f []Finding) []string
```

JSON-теги в snake_case: `seed`, `kind`, `value`, `started_at`, `findings`, `type`, `level`, `evidence`, `source`, `url`, `at`, `sources`, `name`, `status`, `reason`, `next`, `search_links`, `title`.

- [ ] **Step 1:** `git init`, `go mod init nyshka`, закомітити `docs/`.
- [ ] **Step 2: Тест `TestParseSeed`** (таблиця `raw, forced → Kind, Value`):

```go
{"example.com", "", "domain", "example.com"},
{"https://Example.com/path", "", "domain", "example.com"},
{"example.com.", "", "domain", "example.com"},
{"8.8.8.8", "", "ip", "8.8.8.8"},
{"2001:4860:4860::8888", "", "ip", "2001:4860:4860::8888"},
{"Bob@Example.com", "", "email", "bob@example.com"},
{"0671234567", "", "phone", "+380671234567"},
{"+38 (067) 123-45-67", "", "phone", "+380671234567"},
{"ivan_dev", "", "nick", "ivan_dev"},
{"ivan.dev", "nick", "nick", "ivan.dev"},
```

Помилку мають повертати: `""`, `192.168.1.1`, `127.0.0.1`, `+380001`, `приклад.укр` (текст радить форму `xn--`), `-rf`, `a b`, `a/b` з `--type nick`, невідомий `forced`.

- [ ] **Step 3:** Запустити `go test ./...`, очікується FAIL: `undefined: ParseSeed`.
- [ ] **Step 4: Реалізувати `ParseSeed`.** Порядок: IP → email → телефон → домен → нік. Нік: `^[A-Za-z0-9_][A-Za-z0-9._-]{0,38}$`. Зона домену: від 2 латинських літер або `xn--…`. IP через `net/netip`; відхиляти private, loopback, link-local, multicast, unspecified. Телефон через `phonenumbers.Parse(s, "UA")` і `IsValidNumber`, значення у форматі E164.
- [ ] **Step 5: Тести моделі:**
  - `TestMergeKeepsAllEvidence`: однакові `Type`+`Value` з двох джерел дають одну знахідку з двома `Evidence`; факт переважає гіпотезу.
  - `TestNextStepsQuotesAndCaps`: максимум 5 підказок, без самої зачіпки та дублікатів. `NextSteps` бере типи `ip`, `host`, `mail_domain`, `nick`; для ніка додає `--type nick`. Значення поза `[A-Za-z0-9._@+:-]` беруться в одинарні лапки: `a'b` → `'a'\''b'`.
- [ ] **Step 6:** Реалізувати, `go test ./...` → PASS, `git commit -m "feat: seed detection and report model"`.

### Task 2: HTTP-клієнт і запуск джерел

**Files:** Create: `client.go`, `runner.go`, `client_test.go`, `runner_test.go`

**Interfaces:**
- Consumes: типи задачі 1.
- Produces:

```go
type Response struct { Status int; Body []byte }
type Client struct { HTTP *http.Client; Backoff time.Duration } // prod: 1s
func (c *Client) Get(ctx context.Context, url string, h map[string]string) (Response, error)
func (r Response) Err() error // nil for 200, else "HTTP <code>"

type Resolver interface { // *net.Resolver satisfies it
    LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
    LookupMX(ctx context.Context, name string) ([]*net.MX, error)
    LookupNS(ctx context.Context, name string) ([]*net.NS, error)
    LookupTXT(ctx context.Context, name string) ([]string, error)
    LookupAddr(ctx context.Context, addr string) ([]string, error)
}
type Env struct { Client *Client; DNS Resolver; Getenv func(string) string }
type Source struct {
    Name string; Timeout time.Duration // 0 => 15s
    Local bool                         // no network
    Run func(context.Context, *Env, Seed) ([]Finding, error)
}
var ErrNoKey = errors.New("немає ключа")
func RunAll(ctx context.Context, env *Env, seed Seed, src []Source) Report
func (r Report) AllFailed(src []Source) bool
func stubClient(t *testing.T, routes map[string]Response) *Client // client_test.go
```

`stubClient` підміняє `http.RoundTripper`, ключ - точний URL; невідомий URL валить тест.

- [ ] **Step 1: Тести клієнта:**
  - `TestGetRetriesOnce`: 503, потім 200 → статус 200, рівно 2 запити. Постійний 503 → 2 запити, `Err()` = `HTTP 503`.
  - `TestGetDoesNotRetry404`: рівно 1 запит.
  - `TestRetryAfterBeyondDeadline`: 429 з `Retry-After: 60` і дедлайн 1 с → повертається одразу, 1 запит.
  - `TestErrorHidesURL`: мережева помилка для `https://x.test/?key=SECRET` не містить `SECRET` (розгорнути `*url.Error`).
  - `TestBodyLimit`: тіло понад 10 МіБ → помилка «відповідь завелика», а не обрізаний JSON.
- [ ] **Step 2: Тести запуску:**
  - `TestRunAllIsolatesFailure`: джерела з результатом, без результату, з помилкою та з `ErrNoKey` дають `found`, `empty`, `failed`, `skipped`; знахідка на місці; порядок `Sources` збігається зі вхідним.
  - `TestRunAllTimeout`: завислий `Run` з `Timeout: 20ms` → `failed`, причина «тайм-аут».
  - `TestRunAllLimit`: 20 джерел, одночасно не більше 8. Тайм-аут відлічується після отримання місця.
  - `TestAllFailed`: true, лише якщо було хоча б одне нелокальне не пропущене джерело й усі такі впали.
- [ ] **Step 3:** Запустити → FAIL. Реалізувати. User-Agent: `nyshka/0.1`. `RunAll` додає порожнім `Evidence.Source` і `At` ім'я джерела та час, викликає `Merge` і `NextSteps`.
- [ ] **Step 4:** `go test -race ./...` → PASS, `git commit -m "feat: http client and parallel runner"`.

### Task 3: Домен та IP

**Files:** Create: `src_domain.go`, `src_ip.go` і тести

**Interfaces:**
- Consumes: `Client.Get`, `Env`, `Source`, `stubClient`.
- Produces: `func DomainSources(domain string) []Source`, `func IPSources() []Source`, `func dnsErr(error) error` (NXDOMAIN → nil).

| Source | Запит | Знахідки |
|---|---|---|
| `DNS A/AAAA`, `DNS MX`, `DNS NS`, `DNS TXT` | `Resolver` | `ip`, `mx`, `ns`, `txt`, факти |
| `RDAP` (домен) | `https://rdap.org/domain/{d}` | `registrar`, `registered`, `expires`, `domain_status`, `ns` |
| `crt.sh` | `https://crt.sh/?q=%25.{d}&output=json` | `subdomain` |
| `Wayback` | `https://web.archive.org/cdx/search/cdx?url={d}&matchType=domain&output=json&fl=original&collapse=urlkey&limit=1000` | `subdomain`, `archived_url` |
| `RDAP` (IP) | `https://rdap.org/ip/{ip}` | `network` (назва й діапазон), `owner` (`fn` ролі `registrant`), `country` |
| `Зворотний DNS` | `LookupAddr` | `host` |
| `Shodan InternetDB` | `https://internetdb.shodan.io/{ip}` | `port`, `tag`, `host` - факти; `vuln` - **гіпотеза** |
| `Shodan` | `https://api.shodan.io/shodan/host/{ip}?key=…` | `port`, `org`, `os`, `host` |

- [ ] **Step 1: Тести домену:**
  - `TestCrtshFilters`: `name_value` = `"*.a.example.com\nsubjectname@example.com\nexample.com\nevil-example.com\nB.example.com"` → рівно `a.example.com`, `b.example.com`.
  - `TestCrtsh404IsFailure`: 404 → помилка. Перевірено наживо: crt.sh віддає 404 під час збоїв навіть для `wikipedia.org`, тому це не «порожньо». `[]` → порожньо.
  - `TestRDAPWalksUp`: 404 для `www.example.com`, 200 для `example.com` → дані знайдено; зупинитися на двох мітках. Усі 404 → порожньо. 501 → помилка `HTTP 501`.
  - `TestDNSNotFoundIsEmpty`: `&net.DNSError{IsNotFound: true}` → порожньо; інша помилка → помилка.
  - `TestWaybackHeaderRow`: перший рядок `["original"]` ігнорується.
- [ ] **Step 2: Тести IP:**
  - `TestInternetDB`: `{"ports":[53],"vulns":["CVE-2020-0001"],"hostnames":["one.one.one.one"],"tags":[]}` → порт є фактом, CVE гіпотезою. 404 → порожньо.
  - `TestShodanKey`: без ключа `ErrNoKey` і жодного запиту; з ключем `Evidence.URL` = `https://www.shodan.io/host/{ip}`, ключа у звіті немає.
- [ ] **Step 3:** Запустити → FAIL. Реалізувати; crt.sh і Wayback з `Timeout: 30s`.
- [ ] **Step 4:** `go test ./...` → PASS, `git commit -m "feat: domain and ip sources"`.

### Task 4: Email, телефон, пошук

**Files:** Create: `src_email.go`, `src_phone.go`, `src_search.go` і тести

**Interfaces:**
- Consumes: `Resolver`, `dnsErr`, `Client.Get`.
- Produces: `func EmailSources() []Source`, `func PhoneSources() []Source`, `func SearchSource() Source`, `func SearchLinks(seed Seed) []Link`.

| Source | Запит | Знахідки |
|---|---|---|
| `DNS MX`, `SPF`, `DMARC` | MX і TXT домену, TXT `_dmarc.{d}` | `mx`, `spf` (`v=spf1`), `dmarc` (`v=DMARC1`) |
| `Gravatar` | `https://api.gravatar.com/v3/profiles/{sha256 email}` | `name`, `profile`, `location`, `job_title`, `account` з `verified_accounts` |
| `Розбір email` (Local) | - | `mail_domain` факт, `nick` **гіпотеза** (до `@`, без `+тег`, лише якщо це коректний нік) |
| `Have I Been Pwned` | `https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false`, заголовок `hibp-api-key` | `breach` = `Name (BreachDate)`, URL `https://haveibeenpwned.com/` |
| `Розбір номера` (Local) | - | `country`, `line_type`, `format` факти; `carrier` **гіпотеза** |
| `Brave Search` | `https://api.search.brave.com/res/v1/web/search?count=20&q="{value}"`, заголовок `X-Subscription-Token` | `mention` **гіпотеза**: заголовок сторінки, її URL |

- [ ] **Step 1: Тести:**
  - `TestGravatar`: URL містить sha256 від `bob@example.com`; 404 → порожньо.
  - `TestEmailNick`: `bob+shop@example.com` → `nick` `bob`, гіпотеза.
  - `TestHIBP`: без ключа `ErrNoKey`; `[{"Name":"Adobe","BreachDate":"2013-10-04"}]` → `Adobe (2013-10-04)`; 404 → порожньо; 401 → помилка «ключ відхилено».
  - `TestPhone`: `+380671234567` → країна `UA`, тип «мобільний», оператор `Kyivstar` гіпотезою; `+380441234567` → без оператора.
  - `TestSearchLinks`: для Google, Bing і DuckDuckGo значення в лапках і URL-екрановане; для телефону запит об'єднує через `OR` E164, міжнародний і національний формати.
  - `TestBrave`: без ключа `ErrNoKey`; `web.results[].title/url` → `mention`.
- [ ] **Step 2:** Запустити → FAIL. Реалізувати. `SearchLinks` додаються до звіту лише без `NYSHKA_SEARCH_KEY`; `SearchSource` працює для email, телефону й ніка.
- [ ] **Step 3:** `go test ./...` → PASS, `git commit -m "feat: email, phone and search sources"`.

### Task 5: Ніки

**Files:** Create: `sites.json`, `src_nick.go`, `src_nick_test.go`, `live_test.go` (`//go:build live`)

**Interfaces (Produces):**

```go
type Rule struct { Status int; Contains string } // Contains "" => status only
type Site struct { Name, Check, Profile, Nick, Known string; Found, Absent Rule }
func Classify(s Site, r Response) (found bool, err error)
func NickSources() []Source // one per site, sites.json via go:embed
```

`Nick` - regexp допустимого ніка сайту (порожній → загальний), `Known` - нік для живої перевірки, `{}` - місце ніка. Спершу перевіряється `Found`, потім `Absent`, інакше помилка «незрозуміла відповідь». Нік, недопустимий для сайту, дає «порожньо» без запиту.

Список, перевірений 2026-12-14. Якщо не вказано інше: є = 200, немає = 404.

| Сайт | Check | Відмінності | Known |
|---|---|---|---|
| GitHub | `https://github.com/{}` | | torvalds |
| GitLab | `https://gitlab.com/api/v4/users?username={}` | є: `"username":`; немає: 200 `[]` | gitlab-bot |
| Codeberg | `https://codeberg.org/api/v1/users/{}` | | forgejo |
| Docker Hub | `https://hub.docker.com/v2/users/{}/` | | library |
| Hacker News | `https://hacker-news.firebaseio.com/v0/user/{}.json` | є: `"id":`; немає: 200 `null` | pg |
| DEV | `https://dev.to/api/users/by_username?url={}` | | ben |
| Keybase | `https://keybase.io/_/api/1.0/user/lookup.json?usernames={}` | є: `"them":[{`; немає: 200 `"them":[null]` | max |
| Chess.com | `https://api.chess.com/pub/player/{}` | | hikaru |
| Lichess | `https://lichess.org/api/user/{}` | | thibault |
| Telegram | `https://t.me/{}` | є: `tgme_page_title`; немає: 200 `tgme_page` | telegram |
| Mastodon.social | `https://mastodon.social/api/v1/accounts/lookup?acct={}` | | Gargron |
| YouTube | `https://www.youtube.com/@{}` | | youtube |
| SoundCloud | `https://soundcloud.com/{}` | | soundcloud |
| Vimeo | `https://vimeo.com/{}` | | staff |
| Flickr | `https://www.flickr.com/people/{}` | | flickr |
| Dribbble | `https://dribbble.com/{}` | | dribbble |
| MyAnimeList | `https://myanimelist.net/profile/{}` | | Xinil |
| Codeforces | `https://codeforces.com/api/user.info?handles={}` | немає: 400 `not found` | tourist |
| Hugging Face | `https://huggingface.co/api/users/{}/overview` | | julien-c |
| RubyGems | `https://rubygems.org/profiles/{}` | | dhh |
| Bluesky | `https://api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social` | немає: 400 `not found` | jay |
| Patreon | `https://www.patreon.com/{}` | | patreon |
| Scratch | `https://api.scratch.mit.edu/users/{}` | | griffpatch |
| Wikipedia | `https://en.wikipedia.org/w/api.php?action=query&list=users&format=json&ususers={}` | є: `"userid"`; немає: 200 `"missing"` | Jimbo_Wales |

Для API-адрес `Profile` веде на звичайну сторінку профілю. Не брати: Reddit, npm, Medium, TikTok, Pinterest, Twitch, PyPI, Last.fm, Behance, Replit, LeetCode, Kaggle (однакова відповідь для обох випадків) і Steam (429).

- [ ] **Step 1: Тести:**
  - `TestClassify`: Telegram з `tgme_page_title` → є; лише з `tgme_page` → немає; 403, 429 та 200 без маркерів → помилка.
  - `TestSitesValid`: не менше 20 сайтів, назви унікальні, `Check` і `Profile` починаються з `https://` і містять `{}`, regexp компілюються, `Known` непорожній.
  - `TestNickFinding`: `account`, **гіпотеза**, значення - назва сайту, URL - `Profile`.
  - `TestNickNotAllowed`: `ivan.dev` для сайту з `^[a-z0-9-]+$` → порожньо, 0 запитів.
- [ ] **Step 2:** Запустити → FAIL. Реалізувати. Маркери `not found` порівнювати без урахування регістру.
- [ ] **Step 3: `TestLiveSites`** (тег `live`): для кожного сайту `Known` → є, `zqxjv83kd0qwe` → немає. Запуск: `go test -tags live -run TestLiveSites -v .` Сайт, що стабільно не проходить, прибрати зі списку; мінімум 20.
- [ ] **Step 4:** `go test ./...` → PASS, `git commit -m "feat: nickname checks"`.

### Task 6: Вивід

**Files:** Create: `render.go`, `report.html.tmpl`, `render_test.go`

**Interfaces (Produces):**

```go
func RenderText(w io.Writer, r Report) error
func RenderJSON(w io.Writer, r Report) error
func RenderHTML(w io.Writer, r Report) error
func WriteReport(path string, r Report) error // O_EXCL, 0600
func Clean(s string) string                   // drops control and format runes
```

Блоки за порядком: ФАКТИ, ГІПОТЕЗИ, НЕ ВДАЛОСЯ ПЕРЕВІРИТИ, ПРОПУЩЕНО, НІЧОГО НЕ ЗНАЙДЕНО (назви одним рядком), ПОШУК ВРУЧНУ, ДАЛІ. Порожні ФАКТИ та ГІПОТЕЗИ показують «(немає)», решта порожніх блоків ховається. Типи мають українські підписи, невідомий тип друкується як є. Термінал показує URL для гіпотез.

- [ ] **Step 1: Тести:**
  - `TestTextCap`: 25 піддоменів → 20 рядків і `ще 5, дивись -o або --json`; HTML і JSON містять усі 25.
  - `TestTextFailedIsNotEmpty`: `failed` є в «НЕ ВДАЛОСЯ ПЕРЕВІРИТИ» з причиною, `empty` у «НІЧОГО НЕ ЗНАЙДЕНО».
  - `TestHostileValues`: `"\x1b[31mred‮"` → у тексті немає `\x1b` і `‮`; `<script>alert(1)</script>` в HTML екрановано; `javascript:alert(1)` ніде не стає `href`.
  - `TestHTMLSelfContained`: немає `<script`, `<link`, `<img`, `@import`; час показано для кожної знахідки.
  - `TestJSONShape`: розбирається, порожні списки є `[]`, а не `null`.
  - `TestWriteReport`: права `0600`; другий запис у той самий файл → помилка, вміст не змінено.
- [ ] **Step 2:** Запустити → FAIL. Реалізувати через `html/template` і `go:embed`. Посилання лише для `http`/`https`, з `rel="noreferrer noopener"`.
- [ ] **Step 3:** `go test ./...` → PASS, `git commit -m "feat: text, json and html output"`.

### Task 7: CLI, збірка, перевірка

**Files:** Create: `main.go`, `main_test.go`, `build.sh`, `README.md`

**Interfaces:**
- Consumes: усе попереднє.
- Produces: `func run(args []string, env *Env, stdout, stderr io.Writer) int`

- [ ] **Step 1: Тести `run`:**
  - `TestFlagsAfterSeed`: `["0671234567","-o",path]` і `["-o",path,"0671234567"]` працюють однаково.
  - `TestUsageErrors`: без аргументів, дві зачіпки, `--type foo`, `192.168.1.1` → код 2, stdout порожній, пояснення в stderr.
  - `TestExistingReport`: файл `-o` вже існує → код 2 до будь-якого запиту.
  - `TestReportWriteFailure`: неіснуюча папка → результат у stdout, код 1.
  - `TestExitCodes`: усі мережеві джерела впали → 1; частина → 0.
  - `TestJSONStdoutClean`: з `--json` увесь stdout є одним JSON-документом.
  - `TestKeysNeverLeak`: три ключі `SECRET-…`, усі HTTP-запити падають → жодного `SECRET` у stdout, stderr, HTML.
- [ ] **Step 2:** Запустити → FAIL. Реалізувати. Прапорці після зачіпки: `fs.Parse`, забрати один аргумент, `fs.Parse` решти. Обраний тип - у заголовку, повідомлення про хід - у stderr. Ctrl+C через `signal.NotifyContext`.
- [ ] **Step 3:** `build.sh`: `go test ./...`, потім `CGO_ENABLED=0 GOOS=linux GOARCH={amd64,arm64} go build -trimpath -ldflags="-s -w" -o dist/nyshka-linux-{arch} .`
- [ ] **Step 4:** `README.md` українською: встановлення, приклади, ключі, рівні, межі, коди завершення.
- [ ] **Step 5: Перевірка:**

```bash
go vet ./... && go test -race ./... && ./build.sh
file dist/nyshka-linux-amd64          # statically linked
./dist/nyshka-linux-amd64 example.com
./dist/nyshka-linux-amd64 1.1.1.1 --json | jq .sources
./dist/nyshka-linux-amd64 zqxjv83kd0qwe      # 0 акаунтів
./dist/nyshka-linux-amd64 0671234567 -o /tmp/nyshka-check.html
```

Email перевірити на `test@example.com`. Запуск на чистій VM робить користувач: туди копіюється лише бінарник.

- [ ] **Step 6:** `git commit -m "feat: nyshka cli"`.
