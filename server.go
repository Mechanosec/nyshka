package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	//go:embed ui.html.tmpl
	uiHTML string
	//go:embed ui.js
	uiJS string

	uiTmpl = template.Must(template.Must(reportTmpl.Clone()).Parse(uiHTML))
)

// Service is a built-in source that works better with a key.
type Service struct {
	Key, Name, What, URL string
	check                func(key string) (url string, headers map[string]string)
}

var services = []Service{
	{"NYSHKA_SERPER_KEY", "Serper (Google)", "Пошук ніка, email і телефону в Google, оголошеннях, соцмережах і документах", "https://serper.dev/",
		func(k string) (string, map[string]string) {
			return "https://google.serper.dev/account", map[string]string{"X-API-KEY": k}
		}},
	{"NYSHKA_SEARCH_KEY", "Brave Search", "Те саме через Brave; використовується, якщо немає ключа Serper", "https://brave.com/search/api/",
		func(k string) (string, map[string]string) {
			return "https://api.search.brave.com/res/v1/web/search?count=1&q=test", map[string]string{"X-Subscription-Token": k}
		}},
	{"NYSHKA_HIBP_KEY", "Have I Been Pwned", "Назви й дати витоків, де є email", "https://haveibeenpwned.com/API/Key",
		func(k string) (string, map[string]string) {
			return "https://haveibeenpwned.com/api/v3/subscription/status", map[string]string{"hibp-api-key": k}
		}},
	{"NYSHKA_SHODAN_KEY", "Shodan", "Докладніше про IP", "https://account.shodan.io/",
		func(k string) (string, map[string]string) {
			return "https://api.shodan.io/api-info?key=" + url.QueryEscape(k), nil
		}},
}

// checkKey returns errBadKey if the service refused the key, another error if it did not answer.
// Any other answer means the key was accepted: refusals come before everything else.
func (s Service) checkKey(ctx context.Context, env *Env, key string) error {
	link, headers := s.check(key)
	r, err := env.Client.Get(ctx, link, headers)
	if err != nil {
		return err
	}
	if r.Status == 401 || r.Status == 403 || strings.Contains(string(r.Body), "SUBSCRIPTION_TOKEN_INVALID") {
		return errBadKey
	}
	if r.Status >= 500 {
		return r.Err()
	}
	return nil
}

type server struct {
	env    *Env
	store  *Store
	token  string // printed in the terminal, works until the server stops
	launch string // given to the browser on start, works once: process lists are public
	cookie string // cookies are shared by all ports of a host, so the name holds the port

	mu    sync.Mutex
	flash string
}

func newServer(env *Env, port string) *server {
	return &server{env: env, store: env.Store, token: rand.Text(), launch: rand.Text(), cookie: "nyshka_" + port}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { s.page(w, "search", "Пошук", nil) })
	mux.HandleFunc("GET /ui.css", asset("text/css; charset=utf-8", reportCSS))
	mux.HandleFunc("GET /ui.js", asset("text/javascript; charset=utf-8", uiJS))
	mux.HandleFunc("POST /run", s.run)
	mux.HandleFunc("GET /history", s.history)
	mux.HandleFunc("POST /history/delete", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/history", "Звіт видалено.", s.store.DeleteReport(r.PostFormValue("id")))
	})
	mux.HandleFunc("POST /history/clear", func(w http.ResponseWriter, r *http.Request) {
		s.back(w, r, "/history", "Історію очищено.", s.store.ClearHistory())
	})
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
		// A foreign domain may be pointed at 127.0.0.1 to get around the same-origin rule.
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "Невідома адреса", http.StatusForbidden)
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
				http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		if c, err := r.Cookie(s.cookie); err != nil || !same(c.Value, s.token) {
			http.Error(w, "Немає доступу. Відкрий посилання, яке nyshka показала в терміналі.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

func (s *server) page(w http.ResponseWriter, name, title string, data any) {
	s.mu.Lock()
	flash := s.flash
	s.flash = ""
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := uiTmpl.ExecuteTemplate(w, name, map[string]any{"Page": name, "Title": title, "Flash": flash, "Data": data, "Kinds": allKinds}); err != nil {
		fmt.Fprintln(os.Stderr, "Помилка сторінки:", err)
	}
}

// back returns to a page and shows the outcome there.
func (s *server) back(w http.ResponseWriter, r *http.Request, to, ok string, err error) {
	if err != nil {
		ok = "Помилка: " + err.Error()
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
	Type   string `json:"type"`
	Value  string `json:"value"`
	Link   string `json:"link,omitempty"`
	Fact   bool   `json:"fact"`
	Source string `json:"source"`
}

// run streams one JSON object per line: started sources, finished sources, then the report ID.
func (s *server) run(w http.ResponseWriter, r *http.Request) {
	seed, err := ParseSeed(r.PostFormValue("q"), Kind(r.PostFormValue("type")))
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
	env.Progress = func(p Progress) {
		if p.Result == nil {
			send(map[string]any{"seed": p.Seed.Value, "kind": kindNames[p.Seed.Kind], "start": p.Names})
			return
		}
		rows := []row{}
		for _, f := range p.Findings {
			rows = append(rows, row{label(f.Type), Clean(f.Value), pageLink(f), f.Level == Fact, Clean(p.Result.Name)})
		}
		send(map[string]any{"seed": p.Seed.Value, "result": p.Result, "rows": rows})
	}
	report := investigate(r.Context(), &env, seed)
	if r.PostFormValue("deep") != "" && r.Context().Err() == nil {
		report.Deeper = goDeeper(r.Context(), &env, pickDeep(NextSeeds(seed, report.Findings)))
	}
	if r.Context().Err() != nil {
		return // stopped by the user: a partial report would look complete later
	}
	id, err := s.store.SaveReport(report)
	if err != nil {
		send(map[string]string{"error": "Не вдалося зберегти звіт: " + err.Error()})
		return
	}
	send(map[string]string{"done": id})
}

func (s *server) history(w http.ResponseWriter, _ *http.Request) {
	list, err := s.store.History()
	if err != nil {
		http.Error(w, "Не вдалося прочитати історію: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.page(w, "history", "Історія", map[string]any{"List": list, "Dir": s.store.Data})
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	report, err := s.store.LoadReport(r.PathValue("id"))
	if err != nil {
		http.Error(w, "Звіт не знайдено", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The report carries its own stricter script rule in a meta tag.
	w.Header().Set("Content-Security-Policy", "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if err := renderHTML(w, report, r.PathValue("id")); err != nil {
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

func (s *server) services(w http.ResponseWriter, _ *http.Request) {
	keys, err := s.store.Keys()
	custom, err2 := s.store.Services()
	if err := errors.Join(err, err2); err != nil {
		http.Error(w, "Помилка налаштувань: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var built []keyState
	for _, x := range services {
		fromEnv := os.Getenv(x.Key) != ""
		built = append(built, keyState{x, tail(s.env.Getenv(x.Key)), fromEnv})
	}
	type own struct {
		Custom
		Tail string
	}
	var mine []own
	for _, c := range custom {
		mine = append(mine, own{c, tail(keys[c.keyName()])})
	}
	s.page(w, "services", "Сервіси", map[string]any{"Built": built, "Custom": mine, "Path": s.store.Config, "Types": fieldTypes})
}

func (s *server) saveKey(w http.ResponseWriter, r *http.Request) {
	name, key := r.PostFormValue("name"), strings.TrimSpace(r.PostFormValue("value"))
	i := slices.IndexFunc(services, func(x Service) bool { return x.Key == name })
	if i < 0 || key == "" || len(key) > 500 || isControl(key) {
		s.back(w, r, "/services", "", errors.New("порожній або неправильний ключ"))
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
		message = x.Name + ": ключ збережено, але перевірити його не вдалося, сервіс не відповів."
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
	seed, err := ParseSeed(r.PostFormValue("test"), c.Kinds[0])
	if err != nil {
		fail(w, fmt.Errorf("значення для проби: %w", err))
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
		fail(w, errors.New("сервіс відповів, але даних у відповіді немає, спробуй інше значення"))
		return
	}
	answer(w, 200, samples)
}

func (s *server) addService(w http.ResponseWriter, r *http.Request) {
	c, key := customFrom(r), strings.TrimSpace(r.PostFormValue("key"))
	if err := s.store.SaveService(c); err != nil {
		fail(w, err)
		return
	}
	if key != "" {
		if err := s.store.SetKey(c.keyName(), key); err != nil {
			fail(w, err)
			return
		}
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
	base := "http://127.0.0.1:" + actual + "/?token="
	fmt.Fprintf(stderr, "nyshka працює. Якщо браузер не відкрився, відкрий сам:\n\n  %s%s\n\nЗупинити: Ctrl+C\n", base, s.token)
	if open != nil {
		if err := open(base + s.launch); err != nil {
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
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
}
