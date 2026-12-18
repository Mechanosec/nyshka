package main

import (
	"net/http"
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
	page := u.send("GET", "/", nil, func(r *http.Request) { r.AddCookie(w.Result().Cookies()[0]) })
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
