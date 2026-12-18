package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

type uiTest struct {
	*testing.T
	s      *server
	h      http.Handler
	cookie *http.Cookie
}

func newUI(t *testing.T, client *Client) *uiTest {
	store := testStore(t)
	env := offline(fakeDNS{ip: []netip.Addr{netip.MustParseAddr("8.8.8.8")}})
	env.Store, env.Getenv = store, store.Getenv
	if client != nil {
		env.Client = client
	}
	u := &uiTest{T: t, s: newServer(env, "8080")}
	u.h = u.s.handler()
	w := u.send("GET", "/?token="+u.s.token, nil, nil)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code, w.Header())
	}
	u.cookie = w.Result().Cookies()[0]
	return u
}

func (u *uiTest) send(method, path string, form url.Values, change func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+u.s.host+":8080"+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if u.cookie != nil {
		r.AddCookie(u.cookie)
	}
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	u.h.ServeHTTP(w, r)
	return w
}

func TestUIRejectsOutsiders(t *testing.T) {
	u := newUI(t, nil)
	if u.cookie.Value == u.s.token || !strings.HasSuffix(u.s.host, ".localhost") {
		t.Error("the cookie must not open the link, and the host must be unique")
	}
	if !u.cookie.HttpOnly || u.cookie.SameSite != http.SameSiteStrictMode {
		t.Error(u.cookie)
	}
	for name, change := range map[string]func(*http.Request){
		"no cookie":        func(r *http.Request) { r.Header.Del("Cookie") },
		"wrong cookie":     func(r *http.Request) { r.Header.Set("Cookie", u.cookie.Name+"=x") },
		"plain localhost":  func(r *http.Request) { r.Host = "127.0.0.1:8080" },
		"other local page": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"other site":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"DNS rebinding":    func(r *http.Request) { r.Host = "evil.example.com:8080" },
	} {
		for _, path := range []string{"/", "/history", "/services", "/ui.js", "/report/x"} {
			if w := u.send("GET", path, nil, change); w.Code != 403 {
				t.Errorf("%s %s: %d", name, path, w.Code)
			}
		}
	}
	for _, path := range []string{"/run", "/keys", "/keys/delete", "/services", "/services/try", "/services/delete", "/history/delete", "/history/clear", "/projects", "/projects/delete", "/project/x/notmine", "/project/x/note", "/dig", "/history/move"} {
		w := u.send("POST", path, url.Values{}, func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "same-site")
			r.Header.Set("Origin", "http://127.0.0.1:3000")
		})
		if w.Code != 403 {
			t.Errorf("foreign POST %s: %d", path, w.Code)
		}
		if w := u.send("GET", path, nil, nil); path != "/services" && path != "/projects" && w.Code < 400 {
			t.Errorf("GET %s changes something: %d", path, w.Code)
		}
	}
	if w := u.send("GET", "/?token=wrong", nil, func(r *http.Request) { r.Header.Del("Cookie") }); w.Code != 403 {
		t.Error(w.Code)
	}
}

func TestLaunchCodeWorksOnce(t *testing.T) {
	u := newUI(t, nil)
	code := u.s.launch
	u.cookie = nil
	if w := u.send("GET", "/?token="+code, nil, nil); w.Code != 200 {
		t.Error(w.Code)
	}
	if w := u.send("GET", "/?token="+code, nil, nil); w.Code != 403 {
		t.Error("the code seen in the process list still works")
	}
}

func TestUIHeaders(t *testing.T) {
	h := newUI(t, nil).send("GET", "/", nil, nil).Header()
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
		t.Error(h)
	}
}

func TestUIKeys(t *testing.T) {
	status, body := 200, `{"balance":1}`
	u := newUI(t, fakeClient(func(*http.Request) (*http.Response, error) {
		if status == 0 {
			return nil, errors.New("offline")
		}
		return reply(status, body), nil
	}))
	const secret = "abcdefghijklmnop9876"
	save := func(name, value string) string {
		u.send("POST", "/keys", url.Values{"name": {name}, "value": {value}}, nil)
		return u.send("GET", "/services", nil, nil).Body.String()
	}
	if page := save("NYSHKA_SERPER_KEY", " "+secret+"\n"); strings.Contains(page, secret) || !strings.Contains(page, "9876") || !strings.Contains(page, "працює") {
		t.Error(page)
	}
	if u.s.env.Getenv("NYSHKA_SERPER_KEY") != secret {
		t.Error("not saved")
	}
	status, body = 403, `{"message":"Unauthorized."}`
	if page := save("NYSHKA_SERPER_KEY", "bad-bad-bad-bad"); !strings.Contains(page, "відхилив") || u.s.env.Getenv("NYSHKA_SERPER_KEY") != secret {
		t.Error("a rejected key replaced a good one")
	}
	status = 0
	if page := save("NYSHKA_HIBP_KEY", secret); !strings.Contains(page, "не вдалося") || u.s.env.Getenv("NYSHKA_HIBP_KEY") != secret {
		t.Error("offline: the key must be saved with a warning")
	}
	for _, c := range []struct {
		status int
		body   string
	}{{404, "{}"}, {429, "{}"}, {200, "<html>Wi-Fi login"}, {403, "<html>firewall"}} {
		status, body = c.status, c.body
		if page := save("NYSHKA_SHODAN_KEY", secret); !strings.Contains(page, "не вдалося") || strings.Contains(page, "ключ працює") {
			t.Errorf("%d %s proves nothing about the key", c.status, c.body)
		}
	}
	save("PATH", "x")
	if k, _ := u.s.store.Keys(); k["PATH"] != "" {
		t.Error("unknown name saved")
	}
	u.send("POST", "/keys/delete", url.Values{"name": {"NYSHKA_SERPER_KEY"}}, nil)
	if u.s.env.Getenv("NYSHKA_SERPER_KEY") != "" {
		t.Error("not deleted")
	}
}

func TestUIRunAndHistory(t *testing.T) {
	u := newUI(t, nil)
	if w := u.send("POST", "/run", url.Values{"q": {"192.168.1.1"}}, nil); w.Code != 400 {
		t.Error(w.Code)
	}
	out := u.send("POST", "/run", url.Values{"q": {"example.com"}}, nil).Body.String()
	if !strings.Contains(out, `"value":"8.8.8.8"`) || !strings.Contains(out, `"crt.sh"`) || !strings.Contains(out, `"done":"`) {
		t.Fatal(out)
	}
	// The page needs the time limits to tell how long is left.
	if !strings.Contains(out, `"match":"exact"`) {
		t.Error("live rows do not say how they match")
	}
	if !strings.Contains(out, `"limits":[`) {
		t.Error("no time limits in the start event")
	}
	// Live rows land in the same sections as the report.
	if !strings.Contains(out, `"section":"infra"`) {
		t.Error(out)
	}
	// The extended option is on by default: people turn it on every time.
	if page := u.send("GET", "/", nil, nil).Body.String(); !strings.Contains(page, `name="extended" value="1" checked`) {
		t.Error("options are off by default")
	}
	if page := u.send("GET", "/", nil, nil).Body.String(); !strings.Contains(page, `data-sec="accounts"`) {
		t.Error("no live sections on the search page")
	}
	list, _, _ := u.s.store.History(nil)
	if len(list) != 1 {
		t.Fatal(list)
	}
	id := list[0].ID
	if page := u.send("GET", "/history", nil, nil).Body.String(); !strings.Contains(page, "example.com") || !strings.Contains(page, id) {
		t.Error(page)
	}
	page := u.send("GET", "/report/"+id, nil, nil).Body.String()
	if !strings.Contains(page, "<nav") || !strings.Contains(page, `name="lead" value="ip:8.8.8.8"`) {
		t.Error(page)
	}
	w := u.send("GET", "/report/"+id+"/export", nil, nil)
	if strings.Contains(w.Body.String(), "<nav") || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Error(w.Header())
	}
	u.send("POST", "/history/delete", url.Values{"id": {id}}, nil)
	if w := u.send("GET", "/report/"+id, nil, nil); w.Code != 404 {
		t.Error(w.Code)
	}
}

func TestStoppedRunIsNotSaved(t *testing.T) {
	u := newUI(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u.send("POST", "/run", url.Values{"q": {"example.com"}}, func(r *http.Request) { *r = *r.WithContext(ctx) })
	if list, _, _ := u.s.store.History(nil); len(list) != 0 {
		t.Error(list)
	}
}

func TestUIEscapesUntrustedText(t *testing.T) {
	u := newUI(t, nil)
	r := testReport(Finding{Type: "bio", Value: "<script>alert(1)</script>", Level: Hypothesis, Evidence: []Evidence{{Source: "<b>x"}}})
	r.Seed.Value = "<img src=x>"
	id, _ := u.s.store.SaveReport(r)
	for _, path := range []string{"/history", "/report/" + id} {
		if page := u.send("GET", path, nil, nil).Body.String(); strings.Contains(page, "<script>alert") || strings.Contains(page, "<img") || strings.Contains(page, "<b>x") {
			t.Error(path)
		}
	}
}

func TestUICustomService(t *testing.T) {
	u := newUI(t, fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, `{"company":"Ромашка"}`), nil }))
	form := url.Values{"name": {"Мій"}, "kind": {"phone"}, "url": {"https://api.example.com/{}?k={key}"}, "key": {"SECRET-SECRET-SECRET"}, "test": {"0445550100"}}
	if w := u.send("POST", "/services/try", form, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"path":"company"`) {
		t.Fatal(w.Code, w.Body)
	}
	if l, _ := u.s.store.Services(); len(l) != 0 {
		t.Error("a trial was saved")
	}
	if w := u.send("POST", "/services", form, nil); w.Code != 400 {
		t.Error("saved without fields", w.Code)
	}
	form["path"], form["label"] = []string{"company", "other"}, []string{"org", ""}
	if w := u.send("POST", "/services", form, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	l, _ := u.s.store.Services()
	if len(l) != 1 || len(l[0].Fields) != 1 || u.s.env.Getenv(l[0].keyName()) != "SECRET-SECRET-SECRET" {
		t.Error(l)
	}
	if page := u.send("GET", "/services", nil, nil).Body.String(); !strings.Contains(page, "Мій") || strings.Contains(page, "SECRET-SECRET") {
		t.Error(page)
	}
	u.send("POST", "/services/delete", url.Values{"name": {"Мій"}}, nil)
	if l, _ := u.s.store.Services(); len(l) != 0 {
		t.Error(l)
	}
}

func TestRunSavesOptionsAndNeverDigs(t *testing.T) {
	u := newUI(t, nil)
	w := u.send("POST", "/run", url.Values{"q": {"example-shop.ua"}, "type": {"domain"}, "exact": {"1"}, "deep": {"1"}}, nil)
	var id string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		var e struct{ Done string }
		if json.Unmarshal([]byte(line), &e) == nil && e.Done != "" {
			id = e.Done
		}
	}
	rep, err := u.s.store.LoadReport(id)
	if err != nil {
		t.Fatal(err, w.Body.String())
	}
	if rep.Options == nil || *rep.Options != (ScanOptions{Exact: true}) || len(rep.Deeper) != 0 {
		t.Fatalf("%+v %d", rep.Options, len(rep.Deeper))
	}
	if strings.Contains(u.send("GET", "/", nil, nil).Body.String(), `name="deep"`) {
		t.Fatal("the form still offers the deeper check")
	}
}

func TestProjectAssets(t *testing.T) {
	u := newUI(t, nil)
	for path, mime := range map[string]string{"/project.js": "text/javascript", "/project.css": "text/css"} {
		if w := u.send("GET", path, nil, nil); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), mime) || w.Body.Len() < 100 {
			t.Error(path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	id := newProjectVia(u, url.Values{"name": {"exampleshop"}})
	page := u.send("GET", "/project/"+id, nil, nil).Body.String()
	for _, want := range []string{`<script src="/project.js" defer></script>`, `<link rel="stylesheet" href="/project.css">`, `name="project" value="` + id + `"`, `action="/lang"`} {
		if !strings.Contains(page, want) {
			t.Error("missing", want)
		}
	}
	if strings.Count(page, "<script") != 1 || strings.Contains(page, "style=") || strings.Contains(page, "<style") {
		t.Error("inline script or style:", page)
	}
}

func TestRunSaveErrorTranslated(t *testing.T) {
	u := newUI(t, nil)
	u.s.store.Data = "" // nowhere to save
	w := u.send("POST", "/run", url.Values{"q": {"example-shop.ua"}, "type": {"domain"}}, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "nyshka_lang", Value: "en"})
	})
	if !strings.Contains(w.Body.String(), `"error":"Could not save the report: `) {
		t.Error(w.Body.String())
	}
}
