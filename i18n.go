package main

import (
	"net/http"
	"net/url"
	"strings"
)

// words holds every UI string once: key -> {Ukrainian, English}.
var words = map[string][2]string{
	"nav.label":    {"Розділи nyshka", "nyshka sections"},
	"nav.search":   {"Пошук", "Search"},
	"nav.history":  {"Історія", "History"},
	"nav.services": {"Сервіси", "Services"},
	"nav.projects": {"Проєкти", "Projects"},
	"nav.lang":     {"Мова", "Language"},
}

// langOf is "en" only when the visitor chose it; Ukrainian otherwise.
func langOf(r *http.Request) string {
	if c, err := r.Cookie("nyshka_lang"); err == nil && c.Value == "en" {
		return "en"
	}
	return "uk"
}

// tr falls back to Ukrainian, then to the key, so a missing word is visible but harmless.
func tr(lang, key string) string {
	w, ok := words[key]
	if !ok {
		return key
	}
	if lang == "en" && w[1] != "" {
		return w[1]
	}
	if w[0] != "" {
		return w[0]
	}
	return key
}

// wordsFor gives every key under a prefix, for page scripts.
func wordsFor(lang, prefix string) map[string]string {
	out := map[string]string{}
	for k := range words {
		if strings.HasPrefix(k, prefix) {
			out[k] = tr(lang, k)
		}
	}
	return out
}

// setLang remembers the choice and returns to a local page only.
func setLang(w http.ResponseWriter, r *http.Request) {
	lang := "uk"
	if r.FormValue("to") == "en" {
		lang = "en"
	}
	http.SetCookie(w, &http.Cookie{Name: "nyshka_lang", Value: lang, Path: "/", MaxAge: 365 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	back := r.FormValue("back")
	if back == "" || back[0] != '/' || len(back) > 1 && (back[1] == '/' || back[1] == '\\') {
		back = "/"
	}
	u, err := url.ParseRequestURI(back)
	if err != nil {
		u, _ = url.Parse("/")
	}
	q := u.Query() // ponytail: re-encodes the query; the scan must not restart on a language switch
	q.Del("go")
	u.RawQuery = q.Encode()
	back = u.String()
	http.Redirect(w, r, back, http.StatusSeeOther)
}
