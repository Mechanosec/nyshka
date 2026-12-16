package main

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func site(t *testing.T, name string) Site {
	t.Helper()
	i := slices.IndexFunc(sites, func(s Site) bool { return s.Name == name })
	if i < 0 {
		t.Fatalf("no site %s", name)
	}
	return sites[i]
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		site   string
		status int
		body   string
		found  bool
		fail   bool
	}{
		{"Telegram", 200, `<div class="tgme_page"><div class="tgme_page_title">`, true, false},
		{"Telegram", 200, `<div class="tgme_page">`, false, false},
		{"Telegram", 200, `captcha`, false, true},
		{"GitHub", 200, `<meta property="profile:username" content="x">`, true, false},
		{"GitHub", 200, `pricing page`, false, true},
		{"GitHub", 404, ``, false, false},
		{"GitHub", 429, ``, false, true},
		{"Lichess", 200, `{"username":"x"}`, true, false},
		{"Lichess", 403, ``, false, true},
		{"Bluesky", 400, `{"message":"Profile not found"}`, false, false},
		{"Bluesky", 400, `{"message":"other"}`, false, true},
		{"GitLab", 200, `[]`, false, false},
	} {
		found, err := Classify(site(t, c.site), Response{c.status, []byte(c.body)})
		if found != c.found || (err != nil) != c.fail {
			t.Errorf("%s %d %q: %v, %v", c.site, c.status, c.body, found, err)
		}
	}
}

func TestUnrelatedPageIsNeverFound(t *testing.T) {
	for _, s := range sites {
		for _, body := range []string{"<html><title>Just a moment... captcha</title>", `{"ok":true}`} {
			if found, err := Classify(s, Response{200, []byte(body)}); found || err == nil {
				t.Errorf("%s: %q gives found=%v, err=%v", s.Name, body, found, err)
			}
		}
	}
	// The API echoes the nick, so the marker must not match the nick itself.
	if found, _ := Classify(site(t, "Wikipedia"), Response{200, []byte(`{"name":"userid","missing":""}`)}); found {
		t.Error("Wikipedia: nick echoed as a hit")
	}
}

func TestSitesValid(t *testing.T) {
	if len(sites) < 20 {
		t.Fatalf("only %d sites", len(sites))
	}
	seen := map[string]bool{}
	for _, s := range sites {
		if seen[s.Name] || s.Name == "" || s.Known == "" || s.Found.Status == 0 || s.Absent.Status == 0 {
			t.Errorf("bad site %+v", s)
		}
		seen[s.Name] = true
		for _, u := range []string{s.Check + s.Body, s.Profile} {
			if !strings.HasPrefix(u, "https://") || strings.Count(u, "{}") != 1 {
				t.Errorf("%s: bad URL %q", s.Name, u)
			}
		}
		if re, err := regexp.Compile(s.Nick); err != nil || !re.MatchString(s.Known) {
			t.Errorf("%s: regexp %q does not accept %q", s.Name, s.Nick, s.Known)
		}
	}
}

func TestNickFinding(t *testing.T) {
	env := &Env{Client: stubClient(t, map[string]Response{"https://lichess.org/api/user/ivan_dev": {200, []byte(`{"username":"ivan_dev"}`)}})}
	got, f, err := runSource(t, NickSources(), "Lichess", env, Seed{KindNick, "ivan_dev"})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "account=Lichess")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://lichess.org/@/ivan_dev" {
		t.Error(f)
	}
}

func TestNickNotAllowed(t *testing.T) {
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s", r.URL)
		return reply(404, ""), nil
	})}
	got, _, err := runSource(t, NickSources(), "GitHub", env, Seed{KindNick, "ivan.dev"})
	if err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}
