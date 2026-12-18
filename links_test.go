package main

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestGitHubCommitsLinkProfileAndRepo(t *testing.T) {
	body := `{"items":[{"html_url":"https://github.com/bobdev/tool/commit/a1","author":{"login":"bobdev"},"commit":{"author":{"name":"Bob","email":"bob@example.com"}}},
		{"html_url":"https://github.com/bobdev/tool/commit/a2","author":null,"commit":{"author":{"name":"Bob","email":"bob@example.com"}}}]}`
	got, f, err := one(t, EmailSources(), "GitHub, коміти", mailSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "name=Bob", "nick=bobdev", "account=GitHub", "repo=bobdev/tool")
	if pageLink(f[2]) != "https://github.com/bobdev" || pageLink(f[3]) != "https://github.com/bobdev/tool" {
		t.Error(f[2], f[3])
	}
}

func TestBreachLinksToItsPage(t *testing.T) {
	_, f, err := one(t, EmailSources(), "XposedOrNot", mailSeed, 200, `{"ExposedBreaches":{"breaches_details":[{"breach":"1.4 Billion"}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if pageLink(f[0]) != "https://xposedornot.com/breach/1.4%20Billion" {
		t.Error(f)
	}
	// A bare home page explains nothing.
	if l := pageLink(guess("breach", "X", "https://leakcheck.io/")); l != "" {
		t.Error(l)
	}
}

func TestSignedUpLinksToTheSite(t *testing.T) {
	for _, r := range mailRules {
		if webURL(r.Site) == "" {
			t.Error(r.Name, "has no site address")
		}
	}
	if pageLink(guess("signed_up", "X", "https://x.com/")) != "https://x.com/" {
		t.Error("no link")
	}
}

func TestUIReportOffersToCheckValues(t *testing.T) {
	r := Report{Seed: mailSeed, Findings: []Finding{guess("nick", "bobdev", "https://github.com/x/y/commit/1"), guess("name", "Bob", "")}}
	var ui, file bytes.Buffer
	if err := renderHTML(&ui, r, "id", &uiExtra{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	if err := RenderHTML(&file, r); err != nil {
		t.Fatal(err)
	}
	row := func(s string) string {
		_, s, _ = strings.Cut(s, `<td class="value">`)
		s, _, _ = strings.Cut(s, "</td>")
		return s
	}
	// The interface digs the value from this report, so the new scan joins the report's project.
	for _, want := range []string{`<form class="dig" method="post" action="/dig">`, `name="from" value="id"`, `name="lead" value="nick:bobdev"`, ">Dig →</button>"} {
		if !strings.Contains(row(ui.String()), want) {
			t.Error("no", want, "in", row(ui.String()))
		}
	}
	if strings.Contains(ui.String(), `href="/?q=`) {
		t.Error("an unlinked scan is still offered")
	}
	if strings.Contains(file.String(), `href="/?q=`) || strings.Contains(file.String(), `action="/dig"`) {
		t.Error("a saved file has links that only work in the interface")
	}
}

// The public map server is often at capacity and answers 502 at once.
func TestOpenStreetMapBusy(t *testing.T) {
	asked := map[string]int{}
	ok := false
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		asked[r.URL.Host]++
		switch {
		case r.URL.Host != "overpass-api.de":
			return reply(200, `{"remark":"runtime error: open64","elements":[]}`), nil
		case ok && asked[r.URL.Host] > 2:
			return reply(200, `{"elements":[{"type":"node","id":1,"tags":{"name":"Shop"}}]}`), nil
		}
		return reply(502, "at capacity"), nil
	})}
	source := Source{Name: "OpenStreetMap", Run: openStreetMap}
	if _, r := runOne(t.Context(), env, mailSeed, source); r.Status != Skipped || !strings.Contains(r.Reason, "перевантажен") {
		t.Error(r)
	}
	if len(asked) != 2 {
		t.Error("no second server was tried:", asked)
	}
	ok, asked = true, map[string]int{}
	if f, r := runOne(t.Context(), env, mailSeed, source); r.Status != Found || len(f) != 1 {
		t.Error(r, f)
	}
	// A wrong query is our own mistake and must stay visible.
	env.Client = fakeClient(func(*http.Request) (*http.Response, error) { return reply(400, ""), nil })
	if _, r := runOne(t.Context(), env, mailSeed, source); r.Status != Failed {
		t.Error(r)
	}
}

// A robot check is the site's refusal, not a fault: it goes to "skipped".
func TestRobotCheckIsSkipped(t *testing.T) {
	env := &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) {
		r := reply(404, `<html><title>reCAPTCHA</title><div class="g-recaptcha"></div></html>`)
		return r, nil
	})}
	_, r := runOne(t.Context(), env, phoneSeed, Source{Name: "Телефонний довідник", Run: phoneDirectory})
	if r.Status != Skipped || !strings.Contains(r.Reason, "капч") {
		t.Error(r)
	}
	env.Client = fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, "<h1>new design</h1>"), nil })
	if _, r := runOne(t.Context(), env, phoneSeed, Source{Name: "Телефонний довідник", Run: phoneDirectory}); r.Status != Failed {
		t.Error("a changed page must stay visible:", r)
	}
}

func TestOpenStreetMapErrorPage(t *testing.T) {
	n := 0
	env := &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) {
		if n++; n == 1 {
			return reply(200, `<?xml version="1.0"?><osm><remark>rate_limited</remark></osm>`), nil
		}
		return reply(200, `{"elements":[{"type":"node","id":1,"tags":{"name":"Shop"}}]}`), nil
	})}
	if f, r := runOne(t.Context(), env, mailSeed, Source{Name: "OpenStreetMap", Run: openStreetMap}); r.Status != Found || len(f) != 1 {
		t.Error(r)
	}
}
