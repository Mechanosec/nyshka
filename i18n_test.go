package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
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
