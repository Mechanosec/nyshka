package main

import (
	"io"
	"slices"
	"testing"
)

// With --exact only the nick as typed is looked for: no similar nicks, no nick without digits.
func TestExactNick(t *testing.T) {
	names := func(env *Env, seed Seed) (out []string) {
		for _, s := range sourcesFor(env, seed) {
			out = append(out, s.Name)
		}
		return out
	}
	nick := Seed{KindNick, "bob29"}
	if !slices.Contains(names(&Env{Store: testStore(t)}, nick), similarName) {
		t.Fatal("similar nicks are looked for by default")
	}
	exact := &Env{Store: testStore(t), Exact: true}
	if slices.Contains(names(exact, nick), similarName) {
		t.Error("similar nicks with --exact")
	}
	got, _, _ := runSource(t, EmailSources(), "Розбір email", exact, Seed{KindEmail, "mechano29@example.com"})
	wantList(t, got, "mail_domain=example.com", "nick=mechano29")
	var env Env
	if code := runCtx(t.Context(), []string{"--exact", "--help"}, &env, io.Discard, io.Discard); code != 0 || !env.Exact {
		t.Error(code, env.Exact)
	}
}
