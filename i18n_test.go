package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestWordsComplete(t *testing.T) {
	for k, w := range words {
		if w[0] == "" || w[1] == "" {
			t.Errorf("%s: uk=%q en=%q", k, w[0], w[1])
		}
	}
}

func TestLangSwitch(t *testing.T) {
	u := newUI(t, nil)
	w := u.send("POST", "/lang", url.Values{"to": {"en"}, "back": {"/projects"}}, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/projects" {
		t.Fatal(w.Code, w.Header())
	}
	var c string
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "nyshka_lang" && ck.Value == "en" && ck.HttpOnly && ck.Path == "/" {
			c = ck.Value
		}
	}
	if c == "" {
		t.Fatal("no language cookie", w.Header())
	}
	page := u.send("GET", "/", nil, func(r *http.Request) { r.AddCookie(langCookie(t, w)) })
	if body := page.Body.String(); !strings.Contains(body, `<html lang="en">`) || !strings.Contains(body, "Projects") {
		t.Error("page is not English")
	}
}

func TestLangBackStaysLocal(t *testing.T) {
	u := newUI(t, nil)
	for _, back := range []string{"//evil.example", "https://evil.example/", `/\evil.example`, ""} {
		w := u.send("POST", "/lang", url.Values{"to": {"en"}, "back": {back}}, nil)
		if w.Code != 303 || w.Header().Get("Location") != "/" {
			t.Errorf("%q -> %d %q", back, w.Code, w.Header().Get("Location"))
		}
	}
}

func langCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "nyshka_lang" {
			return c
		}
	}
	t.Fatal("no language cookie")
	return nil
}

// Switching language must not start the scan again.
func TestLangBackDropsGo(t *testing.T) {
	u := newUI(t, nil)
	w := u.send("POST", "/lang", url.Values{"to": {"en"}, "back": {"/project/20260101-000000-00000000?q=a.example&type=domain&go=1&run=1&dig=email%3Aa%40example.com&from=x"}}, nil)
	if got := w.Header().Get("Location"); got != "/project/20260101-000000-00000000?q=a.example&type=domain" {
		t.Error(got)
	}
}

// With the EN cookie no page says a Ukrainian word of its own; only data from sources may be Cyrillic.
func TestEnglishPages(t *testing.T) {
	u := newUI(t, nil)
	r := exportFixture()
	r.Findings = append(r.Findings, nickReport().Findings...)
	r.Sources = []SourceResult{{"Wayback", Failed, "тайм-аут"}, {"Shodan", Skipped, ErrNoKey.Error()}, {"DNS MX", Empty, ""}, {"crt.sh", Found, ""},
		{"GitHub", Failed, "HTTP 503"}, {"Gravatar", Failed, "перервано"}}
	id, err := u.s.store.SaveReport(r)
	if err != nil {
		t.Fatal(err)
	}
	other, err := u.s.store.SaveReport(testReport(fact("email", "owner@example.com", "")))
	if err != nil {
		t.Fatal(err)
	}
	p, err := u.s.store.NewProject("example-shop.ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.s.store.UpdateProject(p.ID, func(p *Project) error { p.Scans = append(p.Scans, ProjectScan{Report: id}); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := u.s.store.SaveService(Custom{Name: "Lookup", Kinds: []Kind{KindPhone}, URL: "https://api.example.com/?n={}&k={key}", Fields: []Field{{"name", "a"}, {"carrier", "b"}}}, ""); err != nil {
		t.Fatal(err)
	}
	en := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "nyshka_lang", Value: "en"}) }
	// data of the fixture: values and source names as the sources gave them
	data := strings.NewReplacer("пишіть", "", "Telegram, пости", "", "Пошук у вебі", "", similarName, "")
	cyr := regexp.MustCompile(`\p{Cyrillic}+`)
	check := func(name, body string) {
		t.Helper()
		if bad := cyr.FindAllString(data.Replace(body), 10); bad != nil {
			t.Errorf("%s: %q", name, bad)
		}
	}
	u.send("POST", "/keys/delete", url.Values{"name": {"NYSHKA_SHODAN_KEY"}}, en) // leaves a flash on the next page
	for _, path := range []string{"/services", "/", "/history", "/projects", "/project/" + p.ID, "/project/" + p.ID + "/graph",
		"/report/" + id, "/report/" + other, "/ui.js", "/project.js"} {
		w := u.send("GET", path, nil, en)
		if w.Code != 200 {
			t.Fatal(path, w.Code)
		}
		check(path, w.Body.String())
		if want := map[string]string{"/": "Exact nick only", "/report/" + id: "Source status", "/services": "Key deleted.", "/history": "hypotheses"}[path]; !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: no %q", path, want)
		}
	}
	_, blob, _ := strings.Cut(u.send("GET", "/", nil, en).Body.String(), `<script type="application/json" id="words">`)
	blob, _, _ = strings.Cut(blob, "</script>")
	var ws map[string]string
	if err := json.Unmarshal([]byte(blob), &ws); err != nil || ws["u.chosen"] != "Type: {} (chosen by hand)" || ws["lvl.guess"] != "hypothesis" {
		t.Error(err, blob)
	}
	for path, form := range map[string]url.Values{
		"/run":          {"q": {"???"}},
		"/services/try": {"name": {"x"}, "url": {"http://a"}, "kind": {"phone"}},
		"/services":     {"name": {"Lookup"}, "url": {"https://api.example.com/?n={}"}, "kind": {"phone"}},
	} {
		check(path, u.send("POST", path, form, en).Body.String())
	}
}
