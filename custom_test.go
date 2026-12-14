package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func goodCustom() Custom {
	return Custom{Name: "My API", Kinds: []Kind{KindPhone}, URL: "https://api.example.com/v1/{}?k={key}&n={}", Header: "X-Auth: Bearer {key}",
		Fields: []Field{{"org", "data.company"}, {"Баланс", "data.list.[].n"}, {"tag", "data.ok"}}}
}

func TestCustomService(t *testing.T) {
	s := testStore(t)
	c := goodCustom()
	if err := s.SaveService(c); err != nil {
		t.Fatal(err)
	}
	var link, auth string
	env := &Env{Store: s, Getenv: s.Getenv, Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		link, auth = r.URL.String(), r.Header.Get("X-Auth")
		return reply(200, `{"data":{"company":"Ромашка","list":[{"n":5},{"n":7}],"ok":true}}`), nil
	})}
	src := sourcesFor(env, phoneSeed)
	if _, _, err := runSource(t, src, "My API", env, phoneSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	s.SetKey(c.keyName(), "S&K")
	got, f, err := runSource(t, src, "My API", env, phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Ромашка", "Баланс=5", "Баланс=7", "tag=true")
	if link != "https://api.example.com/v1/+380445550100?k=S%26K&n=%2B380445550100" || auth != "Bearer S&K" {
		t.Error(link, auth)
	}
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://api.example.com/" {
		t.Error(f[0])
	}
	if slices.ContainsFunc(sourcesFor(env, mailSeed), func(x Source) bool { return x.Name == "My API" }) {
		t.Error("a phone service is asked about an email")
	}
}

func TestCustomErrors(t *testing.T) {
	c := goodCustom()
	for status, want := range map[int]string{403: "ключ", 500: "500", 200: "JSON"} {
		env := &Env{Getenv: func(string) string { return "SECRET" }, Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(status, "<html>"), nil })}
		if _, _, err := runSource(t, []Source{c.source()}, c.Name, env, phoneSeed); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%d: %v", status, err)
		}
	}
	env := &Env{Getenv: func(string) string { return "k" }, Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(404, ""), nil })}
	if got, _, err := runSource(t, []Source{c.source()}, c.Name, env, phoneSeed); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestCustomValidation(t *testing.T) {
	if err := goodCustom().validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Custom){
		"no name": func(c *Custom) { c.Name = " " }, "built-in name": func(c *Custom) { c.Name = "github" },
		"no kinds": func(c *Custom) { c.Kinds = nil }, "bad kind": func(c *Custom) { c.Kinds = []Kind{"x"} },
		"http": func(c *Custom) { c.URL = "http://a.com/{}" }, "no place": func(c *Custom) { c.URL = "https://a.com/" },
		"host": func(c *Custom) { c.URL = "https://{}.com/{}" }, "key as host": func(c *Custom) { c.URL = "https://{key}/{}" },
		"user": func(c *Custom) { c.URL = "https://u:p@a.com/{}" }, "header": func(c *Custom) { c.Header = "nope" },
		"header break": func(c *Custom) { c.Header = "X: a\r\nY: b" }, "no fields": func(c *Custom) { c.Fields = nil },
		"empty path": func(c *Custom) { c.Fields = []Field{{"org", ""}} },
	} {
		c := goodCustom()
		change(&c)
		if c.validate() == nil {
			t.Error(name)
		}
	}
}

func TestDeleteServiceDropsKey(t *testing.T) {
	s := testStore(t)
	c := goodCustom()
	s.SaveService(c)
	if err := s.SaveService(c); err == nil {
		t.Error("the same name twice")
	}
	s.SetKey(c.keyName(), "x")
	if err := s.DeleteService(c.Name); err != nil {
		t.Fatal(err)
	}
	k, _ := s.Keys()
	if l, _ := s.Services(); len(l) != 0 || len(k) != 0 {
		t.Error(l, k)
	}
}

func TestFlatten(t *testing.T) {
	got := flatten([]byte(`{"b":{"c":[{"n":1},{"n":2,"m":"x"}]},"a":"text","skip.me":1,"nil":null}`))
	want := []Sample{{"a", "text"}, {"b.c.[].n", "1"}, {"b.c.[].m", "x"}}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestRedirectDropsCustomHeaders(t *testing.T) {
	a, _ := http.NewRequest("GET", "https://a.com/", nil)
	b, _ := http.NewRequest("GET", "https://b.com/", nil)
	b.Header.Set("X-Auth", "SECRET")
	if err := checkRedirect(b, []*http.Request{a}); err != nil || b.Header.Get("X-Auth") != "" {
		t.Error(b.Header, err)
	}
}
