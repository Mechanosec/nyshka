package main

import (
	"net/http"
	"testing"
)

func TestIntelX(t *testing.T) {
	if _, _, err := runSource(t, []Source{{Name: "Intelligence X", Run: intelx}}, "Intelligence X", &Env{Client: stubClient(t, nil)}, phoneSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	intelxWait = 0
	polls := 0
	env := keyEnv(t, "NYSHKA_INTELX_KEY", "k-123456789", func(r *http.Request) (int, string) {
		if r.Header.Get("X-Key") != "k-123456789" {
			return 401, ""
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/intelligent/search" && r.URL.Query().Get("term") == "+380445550100":
			return 200, `{"id":"abc","status":0}`
		case r.URL.Path == "/intelligent/search/result" && r.URL.Query().Get("id") == "abc":
			if polls++; polls == 1 {
				return 200, `{"status":3,"records":[]}`
			}
			return 200, `{"status":1,"records":[
				{"systemid":"s1","name":"combo_ua.txt","date":"2019-05-01 10:00:00","bucketh":"Leaks » Public"},
				{"systemid":"s2","name":"","date":"2021-02-03 00:00:00","bucketh":"Pastes"}]}`
		}
		return 404, ""
	})
	got, f, err := runSource(t, []Source{{Name: "Intelligence X", Run: intelx}}, "Intelligence X", env, phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "breach=Leaks » Public: combo_ua.txt, 2019-05-01", "breach=Pastes, 2021-02-03")
	if f[0].Level != Fact || f[0].Evidence[0].URL != "https://intelx.io/?did=s1" {
		t.Errorf("%+v", f[0])
	}
	// A key it does not know gets an empty 200.
	empty := keyEnv(t, "NYSHKA_INTELX_KEY", "k-123456789", func(*http.Request) (int, string) { return 200, "" })
	if _, _, err := runSource(t, []Source{{Name: "Intelligence X", Run: intelx}}, "Intelligence X", empty, mailSeed); err != errIntelxEmpty {
		t.Error(err)
	}
	for status, want := range map[int]error{402: errNoCredits, 401: errBadKey} {
		env := keyEnv(t, "NYSHKA_INTELX_KEY", "k-123456789", func(*http.Request) (int, string) { return status, "" })
		if _, _, err := runSource(t, []Source{{Name: "Intelligence X", Run: intelx}}, "Intelligence X", env, mailSeed); err != want {
			t.Error(status, err)
		}
	}
}

func TestIntelXWired(t *testing.T) {
	for _, list := range [][]Source{PhoneSources(), EmailSources(), DomainSources("example.com")} {
		if find := func() bool {
			for _, s := range list {
				if s.Name == "Intelligence X" {
					return true
				}
			}
			return false
		}(); !find {
			t.Error("no Intelligence X in", len(list), "sources")
		}
	}
	s := find(t, "NYSHKA_INTELX_KEY")
	if s.balance == nil || s.Cost[0] == "" {
		t.Error(s)
	}
}
