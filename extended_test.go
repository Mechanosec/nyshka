package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestLeakCheck(t *testing.T) {
	body := `{"success":true,"found":2,"fields":["phone","password"],"sources":[{"name":"Canva.com","date":"2019-05"},{"name":"Old","date":""}]}`
	got, f, err := one(t, EmailSources(), "LeakCheck", mailSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "breach=Canva.com (2019-05)", "breach=Old", "leaked=phone, password")
	if f[0].Level != Hypothesis {
		t.Error(f[0])
	}
	// A nick belongs to many people, so it gets one line.
	got, _, _ = one(t, []Source{leakCheckSource}, "LeakCheck", Seed{KindNick, "bob"}, 200, body)
	wantList(t, got, "breach=збігів нік-витік: 2 (Canva.com, Old)")
	if got, _, err := one(t, EmailSources(), "LeakCheck", mailSeed, 200, `{"success":false,"error":"Not found"}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := one(t, EmailSources(), "LeakCheck", mailSeed, 200, `{"success":false,"error":"Limit"}`); err == nil {
		t.Error("an error looks clean")
	}
}

func TestHudsonRockShowsOnlyDate(t *testing.T) {
	body := `{"message":"x","stealers":[{"date_compromised":"2023-04-05T10:11:12.000Z","computer_name":"BOB-PC","ip":"1.2.*.*","top_passwords":["q****1"],"top_logins":["b***b"]}]}`
	got, _, err := one(t, EmailSources(), "Hudson Rock", mailSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "infected=2023-04-05")
	if got, _, err := one(t, EmailSources(), "Hudson Rock", mailSeed, 200, `{"message":"x","stealers":[]}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := one(t, EmailSources(), "Hudson Rock", mailSeed, 200, `{"error":"x"}`); err == nil {
		t.Error("an error looks clean")
	}
}

func TestRegistrations(t *testing.T) {
	rules := []mailRule{{Name: "Json", URL: "https://j.test/", Type: "application/json", Body: `{"email":"{}"}`, Taken: `"taken":true`, Free: `"taken":false`},
		{Name: "Free", URL: "https://f.test/?e={}", Taken: "yes", Free: "no"}, {Name: "Robot", URL: "https://r.test/", Taken: "yes", Free: "no"}}
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "j.test":
			b, _ := io.ReadAll(r.Body)
			return reply(200, fmt.Sprintf(`{"taken":%v}`, r.Method == "POST" && string(b) == `{"email":"bob+1@example.com"}`)), nil
		case "f.test":
			if r.URL.RawQuery != "e=bob%2B1%40example.com" {
				t.Error(r.URL)
			}
			return reply(200, "no"), nil
		}
		return reply(403, "yes, a robot?"), nil
	})}
	got, _, err := runSource(t, []Source{registrations(rules)}, mailName, env, Seed{KindEmail, "bob+1@example.com"})
	wantList(t, got, "signed_up=Json")
	if err == nil || !strings.Contains(err.Error(), "1 із 3") {
		t.Error(err)
	}
}

func names(list []Source) (out []string) {
	for _, s := range list {
		out = append(out, s.Name)
	}
	return out
}

func TestExtendedIsOptIn(t *testing.T) {
	env := &Env{Store: testStore(t)}
	nick := Seed{KindNick, "bob"}
	for _, on := range []bool{false, true} {
		env.Extended = on
		if slices.Contains(names(sourcesFor(env, mailSeed)), mailName) != on || slices.Contains(names(sourcesFor(env, nick)), sensitiveName) != on {
			t.Error("extended =", on)
		}
	}
	for _, s := range wmnSites {
		if s.sensitive() {
			t.Error(s.Name, "is checked without asking")
		}
	}
	if len(wmnSensitive) == 0 || len(mailRules) < 10 {
		t.Error(len(wmnSensitive), len(mailRules))
	}
	for _, r := range mailRules {
		if strings.Contains(strings.ToLower(r.URL), "reset") || strings.Contains(strings.ToLower(r.URL), "forgot") {
			t.Error(r.URL)
		}
	}
}

func TestExtendedStopsAtTheFirstStep(t *testing.T) {
	env := &Env{Store: testStore(t), Extended: true, Getenv: func(string) string { return "" }, DNS: nil, Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(404, ""), nil })}
	r := goDeeper(t.Context(), env, []Lead{{Seed: Seed{KindNick, "bob"}}})
	for _, s := range r[0].Sources {
		if s.Name == sensitiveName {
			t.Error("a guessed nick was checked on sensitive sites")
		}
	}
}

func TestUIExtended(t *testing.T) {
	u := newUI(t, fakeClient(func(*http.Request) (*http.Response, error) { return reply(404, ""), nil }))
	for _, on := range []bool{false, true} {
		form := url.Values{"q": {"bob"}, "type": {"nick"}}
		if on {
			form.Set("extended", "1")
		}
		if body := u.send("POST", "/run", form, nil).Body.String(); strings.Contains(body, sensitiveName) != on {
			t.Error("extended =", on)
		}
	}
	if u.s.env.Extended {
		t.Error("the choice leaked into other checks")
	}
}
