package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	//go:embed ui.html.tmpl
	uiHTML string
	//go:embed ui.css
	uiCSS string
	//go:embed ui.js
	uiJS string
	//go:embed project.css
	projectCSS string
	//go:embed project.js
	projectJS string

	uiTmpl = template.Must(template.Must(reportTmpl.Clone()).Parse(uiHTML))
)

// Service is a built-in source that works better with a key.
type Service struct {
	Key, Name, What, URL string
	Free                 bool                                                            // there is a free tier
	Cost                 string                                                          // what is free and what it costs, from the official pricing page (checked 2026-12)
	balance              func(ctx context.Context, env *Env, key string) (string, error) // nil: the service does not tell
	check                func(key string) (url string, headers map[string]string)
}

var services = []Service{
	{"NYSHKA_SERPER_KEY", "Serper (Google)", "Пошук ніка, email і телефону в Google, оголошеннях, соцмережах і документах", "https://serper.dev/", true, "2500 запитів один раз після реєстрації, без картки. Далі від $50 за 50 тис. запитів, що діють 6 місяців", serperBalance,
		func(k string) (string, map[string]string) {
			return "https://google.serper.dev/account", map[string]string{"X-API-KEY": k}
		}},
	{"NYSHKA_SEARCH_KEY", "Brave Search", "Те саме через Brave; використовується, якщо немає ключа Serper", "https://brave.com/search/api/", true, "Щомісяця $5 безкоштовних кредитів, це близько 1000 запитів. Для підписки потрібна картка. Далі $5 за 1000 запитів", nil,
		func(k string) (string, map[string]string) {
			return "https://api.search.brave.com/res/v1/web/search?count=1&q=test", map[string]string{"X-Subscription-Token": k}
		}},
	{"NYSHKA_GITHUB_KEY", "GitHub", "Ніки й пошти на GitHub і пошук пошти чи номера в публічному коді (GitHub шукає в коді лише з токеном). Без токена GitHub дає лише 60 запитів на годину, і великий пошук їх вичерпує. Токен створюй без жодних прав (Fine-grained, Public repositories)", "https://github.com/settings/personal-access-tokens/new",
		true, "Безкоштовно: 5000 запитів на годину замість 60", githubBalance,
		func(k string) (string, map[string]string) {
			return "https://api.github.com/rate_limit", map[string]string{"Authorization": "Bearer " + k}
		}},
	{"NYSHKA_HIBP_KEY", "Have I Been Pwned", "Назви й дати витоків, де є email", "https://haveibeenpwned.com/API/Key", false, "Від $4,39 на місяць при оплаті за рік, 10 запитів на хвилину", hibpBalance,
		func(k string) (string, map[string]string) {
			return "https://haveibeenpwned.com/api/v3/subscription/status", map[string]string{"hibp-api-key": k}
		}},
	{"NYSHKA_IPQS_KEY", "IPQualityScore", "Номер: імена й пошти, прив'язані до номера, оператор, ризик шахрайства, спам і витоки", "https://www.ipqualityscore.com/create-account", true, "1000 безкоштовних перевірок (на сайті не сказано, на місяць чи один раз). Імена й пошти можуть бути лише на платних тарифах. Перевірка ключа витрачає одну", ipqsBalance,
		func(k string) (string, map[string]string) {
			return "https://www.ipqualityscore.com/api/json/phone/" + url.PathEscape(k) + "/18007333333", nil
		}},
	{"NYSHKA_INTELX_KEY", "Intelligence X", "Номер, пошта, домен: у яких витоках, пастах і дампах вони трапляються. У звіт ідуть лише назви файлів, розділи й дати, без вмісту", "https://intelx.io/signup",
		true, "Безкоштовна реєстрація дає ключ з обмеженою кількістю пошуків (скільки саме, видно після перевірки ключа). Кожна перевірка витрачає один пошук", intelxBalance,
		func(k string) (string, map[string]string) {
			return intelxAPI + "/authenticate/info", map[string]string{"X-Key": k}
		}},
	{"NYSHKA_TWILIO_KEY", "Twilio Lookup", "Номер: ім'я власника лінії (лише США) і поточний оператор. Ключ у вигляді SID:секрет", "https://www.twilio.com/docs/lookup/v2-api", false, "За кожен запит: оператор $0,008, ім'я власника (лише США) $0,01, навіть якщо відповідь порожня. Перевірка ключа безкоштовна. Пробний акаунт без картки", nil,
		func(k string) (string, map[string]string) { // the basic lookup is free
			return "https://lookups.twilio.com/v2/PhoneNumbers/%2B14159929960", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(k))}
		}},
	{"NYSHKA_SHODAN_KEY", "Shodan", "Докладніше про IP", "https://account.shodan.io/", true, "Безкоштовний ключ є, але дає мало. Одноразове членство $49: 100 запитів на місяць. План для API від $69 на місяць", shodanBalance,
		func(k string) (string, map[string]string) {
			return "https://api.shodan.io/api-info?key=" + url.QueryEscape(k), nil
		}},
}

// checkKey returns nil only if the service clearly accepted the key and errBadKey only if it
// clearly refused it. Firewalls, limits and Wi-Fi login pages prove neither.
func (s Service) checkKey(ctx context.Context, env *Env, key string) error {
	link, headers := s.check(key)
	r, err := env.Client.Get(ctx, link, headers)
	if err != nil {
		return errors.New("сервіс не відповів")
	}
	var object map[string]any
	isJSON := json.Unmarshal(r.Body, &object) == nil
	switch {
	case r.Status == 401, isJSON && r.Status == 403, bytes.Contains(r.Body, []byte("SUBSCRIPTION_TOKEN_INVALID")):
		return errBadKey
	case object["success"] == false: // IPQualityScore answers 200 and says what is wrong
		message, _ := object["message"].(string)
		if strings.Contains(strings.ToLower(message), "invalid or unauthorized key") {
			return errBadKey
		}
		return errors.New(strings.TrimSuffix(hideKey(Clean(message), key), "."))
	case r.Status == 200 && isJSON:
		return nil
	}
	return fmt.Errorf("неочікувана відповідь, HTTP %d", r.Status)
}

type server struct {
	env     *Env
	store   *Store
	host    string // own random name: browsers send cookies to every port of a host
	token   string // printed in the terminal, works until the server stops
	launch  string // for the browser opened on start, works once
	session string // the cookie; differs from the token, so it cannot be used as a link
	cookie  string

	mu    sync.Mutex
	flash string

	placing sync.Mutex // ProjectOf and creating a project in one step, so two quick clicks make one project
}

func newServer(env *Env, port string) *server {
	return &server{env: env, store: env.Store, token: rand.Text(), launch: rand.Text(), session: rand.Text(),
		host: "nyshka-" + strings.ToLower(rand.Text()[:10]) + ".localhost", cookie: "nyshka_" + port}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { s.page(w, r, "search", "Пошук", nil) })
	mux.HandleFunc("GET /ui.css", asset("text/css; charset=utf-8", reportCSS+uiCSS))
	mux.HandleFunc("GET /ui.js", asset("text/javascript; charset=utf-8", uiJS))
	mux.HandleFunc("GET /project.css", asset("text/css; charset=utf-8", projectCSS))
	mux.HandleFunc("GET /project.js", asset("text/javascript; charset=utf-8", projectJS))
	mux.HandleFunc("POST /lang", setLang)
	mux.HandleFunc("POST /run", s.run)
	mux.HandleFunc("GET /history", s.history)
	mux.HandleFunc("POST /history/delete", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/history", "Звіт видалено.", s.store.DeleteReport(r.PostFormValue("id")))
	})
	mux.HandleFunc("POST /history/clear", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/history", "Історію очищено.", s.store.ClearHistory())
	})
	mux.HandleFunc("POST /history/move", s.move)
	mux.HandleFunc("GET /projects", s.projects)
	mux.HandleFunc("POST /projects", s.newProject)
	mux.HandleFunc("POST /projects/delete", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/projects", tr(langOf(r), "pl.deleted"), s.store.DeleteProject(r.PostFormValue("id")))
	})
	mux.HandleFunc("GET /project/{id}", s.project)
	mux.HandleFunc("GET /project/{id}/graph", func(w http.ResponseWriter, r *http.Request) {
		s.changeProject(w, r, func(*Project) error { return nil })
	})
	mux.HandleFunc("POST /project/{id}/notmine", s.notMine)
	mux.HandleFunc("POST /project/{id}/note", s.note)
	mux.HandleFunc("POST /dig", s.dig)
	mux.HandleFunc("GET /report/{id}", s.report)
	mux.HandleFunc("GET /report/{id}/export", s.export)
	mux.HandleFunc("GET /services", s.services)
	mux.HandleFunc("POST /services", s.addService)
	mux.HandleFunc("POST /services/try", s.tryService)
	mux.HandleFunc("POST /services/delete", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/services", "Сервіс видалено.", s.store.DeleteService(r.PostFormValue("name")))
	})
	mux.HandleFunc("POST /keys", s.saveKey)
	mux.HandleFunc("POST /keys/delete", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/services", "Ключ видалено.", s.store.SetKey(r.PostFormValue("name"), ""))
	})
	return s.guard(http.NewCrossOriginProtection().Handler(mux))
}

func asset(mime, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", mime)
		io.WriteString(w, body)
	}
}

// guard lets in only the browser that got the secret link.
func (s *server) guard(next http.Handler) http.Handler {
	same := func(a, b string) bool { return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer") // the first address holds the token
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		// Other names are refused: a foreign domain may be pointed at 127.0.0.1.
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != s.host {
			http.Error(w, "Відкрий посилання, яке nyshka показала в терміналі.", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("token"); t != "" && r.Method == http.MethodGet && r.URL.Path == "/" {
			s.mu.Lock()
			once := same(t, s.launch)
			if once {
				s.launch = ""
			}
			s.mu.Unlock()
			if once || same(t, s.token) {
				http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
				// Not a redirect: after one, the browser would still treat the visit as coming from outside.
				h.Set("Content-Type", "text/html; charset=utf-8")
				io.WriteString(w, `<!DOCTYPE html><meta http-equiv="refresh" content="0;url=/"><a href="/">Відкрити nyshka</a>`)
				return
			}
		}
		if from := r.Header.Get("Sec-Fetch-Site"); from == "cross-site" || from == "same-site" {
			http.Error(w, "Запит з іншого сайту відхилено.", http.StatusForbidden)
			return
		}
		if c, err := r.Cookie(s.cookie); err != nil || !same(c.Value, s.session) {
			http.Error(w, "Немає доступу. Відкрий посилання, яке nyshka показала в терміналі.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

func (s *server) page(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	s.mu.Lock()
	flash := s.flash
	s.flash = ""
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := uiTmpl.ExecuteTemplate(w, name, map[string]any{"Page": name, "Title": title, "Flash": flash, "Data": data, "Kinds": allKinds, "Sections": sectionNames, "Lang": langOf(r), "Back": r.URL.RequestURI()}); err != nil {
		fmt.Fprintln(os.Stderr, "Помилка сторінки:", err)
	}
}

// back returns to a page and shows the outcome there.
func (s *server) back(w http.ResponseWriter, r *http.Request, to, ok string, err error) {
	if err != nil {
		ok = tr(langOf(r), "p.error") + ": " + err.Error()
	}
	s.mu.Lock()
	s.flash = ok
	s.mu.Unlock()
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) { answer(w, 400, map[string]string{"error": err.Error()}) }

// row is a finding ready to be shown while the check is still running.
type row struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Link    string `json:"link,omitempty"`
	Fact    bool   `json:"fact"`
	Source  string `json:"source"`
	Section string `json:"section"`
	Chip    bool   `json:"chip,omitempty"` // an account with a profile link
	Match   string `json:"match"`          // see matchOf
}

// run streams one JSON object per line: started sources, finished sources, then the report ID.
func (s *server) run(w http.ResponseWriter, r *http.Request) {
	seed, err := ParseSeed(r.PostFormValue("q"), Kind(r.PostFormValue("type")))
	if err != nil {
		fail(w, err)
		return
	}
	project, parentID := r.PostFormValue("project"), r.PostFormValue("parent")
	parent, err := s.place(langOf(r), &project, parentID)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	var mu sync.Mutex
	enc, flush := json.NewEncoder(w), http.NewResponseController(w)
	send := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		enc.Encode(v)
		flush.Flush()
	}
	env := *s.env
	env.Extended = r.PostFormValue("extended") != ""
	env.Exact = r.PostFormValue("exact") != ""
	if parent.Options != nil { // a dig repeats the options of the scan it grew from
		env.Extended, env.Exact = parent.Options.Extended, parent.Options.Exact
	} else if parentID != "" { // a report older than saved options: the main page defaults
		env.Extended, env.Exact = true, false
	}
	env.Progress = func(p Progress) {
		if p.Names != nil {
			limits := make([]int, len(p.Limits))
			for i, l := range p.Limits {
				limits[i] = int(l.Seconds())
			}
			send(map[string]any{"seed": p.Seed.Value, "kind": kindNames[p.Seed.Kind], "start": p.Names, "limits": limits})
			return
		}
		name := p.Source
		if p.Result != nil {
			name = p.Result.Name
		}
		under := ""
		if p.Seed != seed { // a lead of the deeper check
			under = matchLead
			if p.Seed.Kind == KindNick && seed.Kind == KindNick && baseNick(p.Seed.Value) == baseNick(seed.Value) {
				under = matchVariant
			}
		}
		rows := []row{}
		for _, f := range p.Findings {
			link := pageLink(f)
			rows = append(rows, row{label(f.Type), Clean(f.Value), link, f.Level == Fact, Clean(name), sectionOf(p.Seed.Kind, f.Type), f.Type == "account" && link != "", matchOf(f, under)})
		}
		if p.Result == nil {
			send(map[string]any{"seed": p.Seed.Value, "partial": name, "rows": rows})
			return
		}
		send(map[string]any{"seed": p.Seed.Value, "result": p.Result, "rows": rows})
	}
	report := investigate(r.Context(), &env, seed)
	report.Options = &ScanOptions{Extended: env.Extended, Exact: env.Exact}
	LinkAvatars(&report)
	if r.Context().Err() != nil {
		return // stopped by the user: a partial report would look complete later
	}
	id, err := s.store.SaveReport(report)
	if err != nil {
		send(map[string]string{"error": tr(langOf(r), "e.save") + err.Error()})
		return
	}
	done := map[string]string{"done": id}
	if project != "" {
		x := ProjectScan{Report: id, Parent: parentID}
		if parentID != "" {
			leads := NextSeeds(parent.Seed, parent.Findings)
			if i := slices.IndexFunc(leads, func(l Lead) bool { return leadKey(l.Seed) == r.PostFormValue("lead") }); i >= 0 {
				x.Lead = &leads[i]
			}
		}
		if _, err := s.store.UpdateProject(project, func(p *Project) error {
			p.Scans = append(p.Scans, x)
			if note, ok := p.Notes[r.PostFormValue("lead")]; ok && x.Lead != nil { // the note on the lead moves to its scan
				delete(p.Notes, r.PostFormValue("lead"))
				p.Notes[id] = note
			}
			return nil
		}); err != nil {
			send(map[string]string{"error": tr(langOf(r), "e.notInProject") + err.Error()})
			return
		}
		done["project"] = project
	}
	send(done)
}

// place checks, before a scan starts, where it goes: the parent must be in the project,
// and a parent outside any project gets one made around it.
func (s *server) place(lang string, project *string, parentID string) (parent Report, err error) {
	if parentID != "" {
		if parent, err = s.store.LoadReport(parentID); err != nil {
			return parent, errors.New(tr(lang, "e.noParent"))
		}
		if *project == "" {
			p, err := s.projectFor(parentID, parent)
			if err != nil {
				return parent, err
			}
			*project = p.ID
		}
	}
	if *project == "" {
		return parent, nil
	}
	p, err := s.store.LoadProject(*project)
	if err != nil {
		return parent, errors.New(tr(lang, "e.noProject"))
	}
	if parentID != "" && !slices.ContainsFunc(p.Scans, func(x ProjectScan) bool { return x.Report == parentID }) {
		return parent, errors.New(tr(lang, "e.foreignParent"))
	}
	return parent, nil
}

// projectFor gives the project of a report, or makes one named after its seed with the report as root.
func (s *server) projectFor(id string, r Report) (Project, error) {
	s.placing.Lock()
	defer s.placing.Unlock()
	p, ok, err := s.store.ProjectOf(id)
	if ok || err != nil {
		return p, err
	}
	if p, err = s.store.NewProject(r.Seed.Value); err != nil {
		return p, err
	}
	return s.store.UpdateProject(p.ID, func(p *Project) error { p.Scans = append(p.Scans, ProjectScan{Report: id}); return nil })
}

func (s *server) dig(w http.ResponseWriter, r *http.Request) {
	from, lead := r.PostFormValue("from"), r.PostFormValue("lead")
	report, err := s.store.LoadReport(from)
	if err != nil {
		http.Error(w, tr(langOf(r), "e.noReport"), http.StatusNotFound)
		return
	}
	p, err := s.projectFor(from, report)
	if err != nil {
		s.back(w, r, "/report/"+from, "", err)
		return
	}
	http.Redirect(w, r, "/project/"+p.ID+"?"+url.Values{"dig": {lead}, "from": {from}}.Encode(), http.StatusSeeOther)
}

// move puts a report from the history into a project as a root.
func (s *server) move(w http.ResponseWriter, r *http.Request) {
	id, to := r.PostFormValue("id"), r.PostFormValue("project")
	report, err := s.store.LoadReport(id)
	if err != nil {
		s.back(w, r, "/history", "", errors.New(tr(langOf(r), "e.noReport")))
		return
	}
	s.placing.Lock()
	defer s.placing.Unlock()
	if _, ok, err := s.store.ProjectOf(id); ok || err != nil {
		s.back(w, r, "/history", "", cmp.Or(err, errors.New(tr(langOf(r), "pl.taken"))))
		return
	}
	if to == "new" {
		p, err := s.store.NewProject(report.Seed.Value)
		if err != nil {
			s.back(w, r, "/history", "", err)
			return
		}
		to = p.ID
	}
	if _, err := s.store.UpdateProject(to, func(p *Project) error { p.Scans = append(p.Scans, ProjectScan{Report: id}); return nil }); err != nil {
		s.back(w, r, "/history", "", err)
		return
	}
	http.Redirect(w, r, "/project/"+to, http.StatusSeeOther)
}

func (s *server) projects(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Projects()
	if err != nil {
		http.Error(w, tr(langOf(r), "e.projects")+err.Error(), http.StatusInternalServerError)
		return
	}
	s.page(w, r, "projects", tr(langOf(r), "pl.title"), list)
}

// newProject makes a project; with a value, its page starts the first scan.
func (s *server) newProject(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.PostFormValue("q"))
	name := []rune(cmp.Or(strings.TrimSpace(r.PostFormValue("name")), q, tr(langOf(r), "project.untitled")))
	p, err := s.store.NewProject(string(name[:min(len(name), 200)]))
	if err != nil {
		s.back(w, r, "/projects", "", err)
		return
	}
	to := "/project/" + p.ID
	if q != "" {
		v := url.Values{"q": {q}, "run": {"1"}}
		for _, k := range []string{"type", "extended", "exact"} {
			if t := r.PostFormValue(k); t != "" {
				v.Set(k, t)
			}
		}
		to += "?" + v.Encode()
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *server) project(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.LoadProject(r.PathValue("id"))
	if err != nil {
		http.Error(w, tr(langOf(r), "e.noProject"), http.StatusNotFound)
		return
	}
	s.page(w, r, "project", p.Name, p.ID)
}

// changeProject applies a change and answers with the graph the project page draws.
func (s *server) changeProject(w http.ResponseWriter, r *http.Request, change func(*Project) error) {
	id := r.PathValue("id")
	p, err := s.store.LoadProject(id)
	if err == nil && r.Method == http.MethodPost {
		p, err = s.store.UpdateProject(id, change)
	}
	if errors.Is(err, fs.ErrNotExist) {
		answer(w, 404, map[string]string{"error": tr(langOf(r), "e.noProject")})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	usage, _ := s.store.Usage()
	answer(w, 200, map[string]any{"graph": buildGraph(p, s.store.ReportsOf(p)), "words": wordsFor(langOf(r), "p."),
		"serper": usage["NYSHKA_SERPER_KEY"][time.Now().Format("2006-01")]})
}

func (s *server) notMine(w http.ResponseWriter, r *http.Request) {
	key, on := r.PostFormValue("key"), r.PostFormValue("on") != ""
	if key == "" || len(key) > 500 {
		fail(w, errors.New(tr(langOf(r), "e.badLead")))
		return
	}
	change := func(p *Project) error {
		p.NotMine = slices.DeleteFunc(p.NotMine, func(k string) bool { return k == key })
		if on {
			p.NotMine = append(p.NotMine, key)
		}
		return nil
	}
	if back := r.PostFormValue("back"); back != "" { // a plain form from the report page
		_, err := s.store.UpdateProject(r.PathValue("id"), change)
		s.back(w, r, localPath(back), "", err)
		return
	}
	s.changeProject(w, r, change)
}

func (s *server) note(w http.ResponseWriter, r *http.Request) {
	node, text := r.PostFormValue("node"), []rune(strings.TrimSpace(r.PostFormValue("text")))
	if node == "" || len(node) > 500 {
		fail(w, errors.New(tr(langOf(r), "e.badNode")))
		return
	}
	s.changeProject(w, r, func(p *Project) error {
		if len(text) == 0 {
			delete(p.Notes, node)
			return nil
		}
		if p.Notes == nil {
			p.Notes = map[string]string{}
		}
		p.Notes[node] = string(text[:min(len(text), 2000)])
		return nil
	})
}

func (s *server) history(w http.ResponseWriter, r *http.Request) {
	projects, _ := s.store.Projects() // a missing project column must not hide the history
	list, broken, err := s.store.History(projects)
	if err != nil {
		http.Error(w, "Не вдалося прочитати історію: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.page(w, r, "history", "Історія", map[string]any{"List": list, "Broken": broken, "Dir": s.store.Data, "Projects": projects})
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	report, err := s.store.LoadReport(id)
	if err != nil {
		http.Error(w, "Звіт не знайдено", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The report carries its own stricter script rule in a meta tag.
	w.Header().Set("Content-Security-Policy", "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	ui := &uiExtra{Lang: langOf(r)}
	var reports map[string]Report
	if p, ok, _ := s.store.ProjectOf(id); ok { // an unreadable project only hides the project part
		ui.Project, reports = &p, s.store.ReportsOf(p)
	}
	ui.Leads = leadStates(report, id, ui.Project, reports)
	if err := renderHTML(w, report, id, ui); err != nil {
		fmt.Fprintln(os.Stderr, "Помилка сторінки:", err)
	}
}

func (s *server) export(w http.ResponseWriter, r *http.Request) {
	report, err := s.store.LoadReport(r.PathValue("id"))
	if err != nil {
		http.Error(w, "Звіт не знайдено", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nyshka-`+r.PathValue("id")+`.html"`)
	RenderHTML(w, report)
}

// keyState describes a key without showing it.
type keyState struct {
	Service
	Tail    string // "" means no key
	FromEnv bool
	Spent   int    // requests nyshka sent this month
	Balance string // what the service says is left; "" when it does not tell
	Unknown string // why the balance is not known
}

func tail(key string) string {
	if key == "" {
		return ""
	}
	if len(key) < 12 {
		return "••••"
	}
	return "••••" + key[len(key)-4:]
}

func (s *server) services(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.Keys()
	custom, err2 := s.store.Services()
	if err := errors.Join(err, err2); err != nil {
		http.Error(w, "Помилка налаштувань: "+err.Error(), http.StatusInternalServerError)
		return
	}
	usage, _ := s.store.Usage()
	month := time.Now().Format("2006-01")
	built := make([]keyState, len(services))
	var wg sync.WaitGroup
	for i, x := range services {
		key := s.env.Getenv(x.Key)
		built[i] = keyState{Service: x, Tail: tail(key), FromEnv: os.Getenv(x.Key) != "", Spent: usage[x.Key][month]}
		if key == "" || x.balance == nil {
			continue
		}
		wg.Go(func() { // the services answer in parallel, and a slow one only loses its line
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			if b, err := x.balance(ctx, s.env, key); err != nil {
				built[i].Unknown = err.Error()
			} else {
				built[i].Balance = b
			}
		})
	}
	wg.Wait()
	type own struct {
		Custom
		Tail string
	}
	var mine []own
	for _, c := range custom {
		mine = append(mine, own{c, tail(keys[c.keyName()])})
	}
	s.page(w, r, "services", "Сервіси", map[string]any{"Built": built, "Custom": mine, "Path": s.store.Config, "Types": fieldTypes})
}

func (s *server) saveKey(w http.ResponseWriter, r *http.Request) {
	name, key := r.PostFormValue("name"), strings.TrimSpace(r.PostFormValue("value"))
	i := slices.IndexFunc(services, func(x Service) bool { return x.Key == name })
	custom, _ := s.store.Services()
	own := slices.ContainsFunc(custom, func(c Custom) bool { return c.keyName() == name })
	if i < 0 && !own || key == "" || len(key) > 500 || isControl(key) {
		s.back(w, r, "/services", "", errors.New("порожній або неправильний ключ"))
		return
	}
	if own {
		s.back(w, r, "/services", "Ключ збережено. Чи він працює, покаже наступна перевірка.", s.store.SetKey(name, key))
		return
	}
	x := services[i]
	ctx, cancel := context.WithTimeout(r.Context(), defaultTimeout)
	defer cancel()
	err := x.checkKey(ctx, s.env, key)
	if errors.Is(err, errBadKey) {
		s.back(w, r, "/services", "", errors.New(x.Name+" відхилив цей ключ, його не збережено"))
		return
	}
	message := x.Name + ": ключ працює і збережений."
	if err != nil {
		message = x.Name + ": ключ збережено, але перевірити його не вдалося: " + err.Error() + "."
	}
	s.back(w, r, "/services", message, s.store.SetKey(name, key))
}

func customFrom(r *http.Request) Custom {
	r.ParseForm()
	c := Custom{Name: strings.TrimSpace(r.PostForm.Get("name")), URL: strings.TrimSpace(r.PostForm.Get("url")), Header: strings.TrimSpace(r.PostForm.Get("header"))}
	for _, k := range r.PostForm["kind"] {
		c.Kinds = append(c.Kinds, Kind(k))
	}
	labels := r.PostForm["label"]
	for i, p := range r.PostForm["path"] {
		if i < len(labels) && strings.TrimSpace(labels[i]) != "" {
			c.Fields = append(c.Fields, Field{fieldType(strings.TrimSpace(labels[i])), p})
		}
	}
	return c
}

func (s *server) tryService(w http.ResponseWriter, r *http.Request) {
	c := customFrom(r)
	if err := c.validateRequest(); err != nil {
		fail(w, err)
		return
	}
	var seed Seed
	var err error
	for _, k := range c.Kinds {
		if seed, err = ParseSeed(r.PostFormValue("test"), k); err == nil {
			break
		}
	}
	if err != nil {
		fail(w, errors.New("значення для проби не схоже на те, що перевіряє сервіс"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), defaultTimeout)
	defer cancel()
	resp, err := c.request(ctx, s.env, seed.Value, strings.TrimSpace(r.PostFormValue("key")))
	switch {
	case errors.Is(err, ErrNoKey):
		err = errors.New("в адресі чи заголовку є {key}, але ключ не вказано")
	case errors.Is(err, context.DeadlineExceeded):
		err = errors.New("сервіс не відповів вчасно")
	case err == nil && resp.Status == http.StatusNotFound:
		err = errors.New("сервіс відповів 404: адреса неправильна або про це значення нічого немає, спробуй інше")
	}
	if err != nil {
		fail(w, err)
		return
	}
	samples := flatten(resp.Body)
	if len(samples) == 0 {
		fail(w, errors.New("сервіс відповів, але придатних полів у відповіді немає, спробуй інше значення"))
		return
	}
	answer(w, 200, samples)
}

func (s *server) addService(w http.ResponseWriter, r *http.Request) {
	c, key := customFrom(r), strings.TrimSpace(r.PostFormValue("key"))
	if len(key) > 500 || isControl(key) {
		fail(w, errors.New("неправильний ключ"))
		return
	}
	if err := s.store.SaveService(c, key); err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	s.flash = "Сервіс «" + c.Name + "» додано."
	s.mu.Unlock()
	answer(w, 200, map[string]bool{"ok": true})
}

// fieldTypes are the labels nyshka understands: some of them become leads.
var fieldTypes = []string{"name", "nick", "email", "link", "location", "address", "org", "job_title", "bio", "carrier", "ip", "host", "account", "joined", "tag", "rating", "review"}

// fieldType turns a label picked from the list back into its type; any other text stays a label.
func fieldType(text string) string {
	for _, t := range fieldTypes {
		if t == text || strings.EqualFold(labels[t], text) {
			return t
		}
	}
	return text
}

// launchFile passes the link to the browser through a private file:
// other users of the computer can read command lines.
func (s *server) launchFile(port string) (string, error) {
	if s.store.Data == "" {
		return "", errNoFolder
	}
	if err := os.MkdirAll(s.store.Data, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(s.store.Data, "open-"+port+".html")
	link := "http://" + s.host + ":" + port + "/?token=" + s.launch
	os.Remove(path) // a leftover of a killed run
	return path, os.WriteFile(path, []byte(`<!DOCTYPE html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=`+link+`"><a href="`+link+`">nyshka</a>`), 0o600)
}

const uiUsage = `Використання: nyshka ui [--port ПОРТ]

Відкриває nyshka в браузері. Доступно лише з цього комп'ютера.
`

// runUI serves the interface until ctx ends. open starts a browser; nil means there is none.
func runUI(ctx context.Context, args []string, env *Env, stderr io.Writer, open func(string) error) int {
	fs := flag.NewFlagSet("nyshka ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, uiUsage) }
	port := fs.Uint("port", 0, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() > 0 || *port > 65535 {
		fs.Usage()
		return 2
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		fmt.Fprintln(stderr, "Не вдалося запустити:", err)
		return 1
	}
	_, actual, _ := net.SplitHostPort(l.Addr().String())
	s := newServer(env, actual)
	fmt.Fprintf(stderr, "nyshka працює. Якщо браузер не відкрився, відкрий сам:\n\n  http://%s:%s/?token=%s\n\nЗупинити: Ctrl+C\n", s.host, actual, s.token)
	if open != nil {
		path, err := s.launchFile(actual)
		if err == nil {
			defer os.Remove(path)
			err = open(path)
		}
		if err != nil {
			fmt.Fprintln(stderr, "Браузер не відкрився:", err)
		}
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		<-ctx.Done()
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(stop)
	}()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "Сервер зупинився:", err)
		return 1
	}
	return 0
}

// browser returns a way to open a link, or nil on a machine without a desktop.
func browser() func(string) error {
	path, err := exec.LookPath("xdg-open")
	if err != nil || os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil
	}
	return func(link string) error {
		cmd := exec.Command(path, link)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // Ctrl+C here must not close the browser
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
}
