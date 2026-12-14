package main

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestCertSpotter(t *testing.T) {
	u := "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names"
	body := `[{"dns_names":["*.example.com","a.example.com","example.com","*.sister.org","sister.org"]}]`
	got, f, err := runSource(t, DomainSources("example.com"), "Cert Spotter", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})}, Seed{KindDomain, "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=a.example.com", "related_domain=sister.org")
	if f[1].Level != Hypothesis {
		t.Error("a shared certificate does not prove common ownership")
	}
}

func TestHackerTarget(t *testing.T) {
	for _, c := range []struct {
		body string
		want []string
		fail bool
	}{
		{"example.com,8.8.8.8\nwww.example.com,8.8.4.4\nevil.com,1.1.1.1", []string{"subdomain=www.example.com"}, false},
		{"error invalid host", nil, false},
		{"No DNS A records found", nil, false},
		{"API count exceeded - Increase Quota with Membership", nil, true},
	} {
		env := &Env{Client: stubClient(t, map[string]Response{"https://api.hackertarget.com/hostsearch/?q=example.com": {200, []byte(c.body)}})}
		got, _, err := runSource(t, DomainSources("example.com"), "HackerTarget", env, Seed{KindDomain, "example.com"})
		if (err != nil) != c.fail {
			t.Errorf("%q: %v", c.body, err)
		}
		wantList(t, got, c.want...)
	}
}

const urlscanBody = `{"results":[
{"task":{"uuid":"u1","time":"2026-12-14T16:59:31.042Z"},"page":{"domain":"a.example.com","ip":"8.8.8.8","title":"Sub"}},
{"task":{"uuid":"u2","time":"2026-12-13T16:59:31.042Z"},"page":{"domain":"example.com","ip":"8.8.8.8","title":"Example","server":"nginx"}},
{"task":{"uuid":"u3","time":"2026-12-12T16:59:31.042Z"},"page":{"domain":"other.org","ip":"9.9.9.9","title":"Other"}}]}`

func TestURLScanDomain(t *testing.T) {
	u := "https://urlscan.io/api/v1/search/?size=100&q=page.domain%3Aexample.com"
	got, f, err := runSource(t, DomainSources("example.com"), "urlscan.io", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(urlscanBody)}})}, Seed{KindDomain, "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=a.example.com", "seen_ip=8.8.8.8 (2026-12-14)", "page_title=Example", "server=nginx")
	if f[0].Evidence[0].URL != "https://urlscan.io/result/u1/" {
		t.Error(f[0])
	}
}

func TestURLScanIP(t *testing.T) {
	u := "https://urlscan.io/api/v1/search/?size=100&q=page.ip%3A%221.1.1.1%22"
	got, _, err := runSource(t, IPSources(), "urlscan.io", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(strings.ReplaceAll(strings.ReplaceAll(urlscanBody, "8.8.8.8", "1.1.1.1"), "a.example.com", "example.com"))}})}, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "seen_site=example.com (2026-12-14)")
}

func TestRIPEstat(t *testing.T) {
	u := "https://stat.ripe.net/data/prefix-overview/data.json?sourceapp=nyshka&resource=1.1.1.1"
	body := `{"data":{"announced":true,"resource":"1.1.1.0/24","asns":[{"asn":13335,"holder":"CLOUDFLARENET - Cloudflare, Inc."}]}}`
	got, _, err := runSource(t, IPSources(), "RIPEstat", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})}, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "asn=AS13335 CLOUDFLARENET - Cloudflare, Inc.", "prefix=1.1.1.0/24")
}

func TestGitHubCommits(t *testing.T) {
	u := "https://api.github.com/search/commits?per_page=20&q=author-email%3Abob%40example.com"
	body := `{"items":[
{"html_url":"https://github.com/r/c/1","author":{"login":"stranger"},"commit":{"author":{"name":"Other","email":"other@example.com"}}},
{"html_url":"https://github.com/r/c/2","author":{"login":"bobby"},"commit":{"author":{"name":"Bob B","email":"Bob@example.com"}}},
{"html_url":"https://github.com/r/c/3","author":null,"commit":{"author":{"name":"Bob B","email":"bob@example.com"}}}]}`
	got, f, err := runSource(t, EmailSources(), "GitHub, коміти", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})}, mailSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "name=Bob B", "nick=bobby")
	if f[0].Level != Hypothesis { // anyone can put any email into a commit
		t.Error(f)
	}
}

func TestPGPKey(t *testing.T) {
	u := "https://keys.openpgp.org/vks/v1/by-email/bob@example.com"
	for status, want := range map[int][]string{200: {"pgp_key=є"}, 404: nil} {
		got, _, err := runSource(t, EmailSources(), "OpenPGP", &Env{Client: stubClient(t, map[string]Response{u: {status, nil}})}, mailSeed)
		if err != nil {
			t.Error(err)
		}
		wantList(t, got, want...)
	}
}

func TestNextSeedsFromProfile(t *testing.T) {
	got := NextSteps(Seed{KindNick, "bob"}, []Finding{
		{Type: "link", Value: "https://github.com/bobby"}, {Type: "link", Value: "https://bob.dev/"}, {Type: "link", Value: "https://news.example/post/1"},
		{Type: "email", Value: "me@bob.dev"}, {Type: "nick", Value: "bobby"}, {Type: "nick", Value: "BOB"}, {Type: "mail_domain", Value: "gmail.com"},
	})
	wantList(t, got, "nyshka bob.dev", "nyshka me@bob.dev", "nyshka --type nick bobby")
}

func TestDeepGoesOneStep(t *testing.T) {
	var mu sync.Mutex
	requests := map[string]int{}
	env := offline(fakeDNS{})
	env.Client = fakeClient(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		requests[r.URL.String()]++
		mu.Unlock()
		if r.URL.Host == "dev.to" && r.URL.Query().Get("url") == "bob" {
			return reply(200, `{"username":"bob","github_username":"bobby"}`), nil
		}
		if r.URL.Host == "dev.to" && r.URL.Query().Get("url") == "bobby" {
			return reply(200, `{"username":"bobby","github_username":"thirdnick"}`), nil
		}
		return reply(404, ""), nil
	})
	_, shallow, _ := runCLI(env, "bob")
	if strings.Contains(shallow, "bobby (нік)") {
		t.Error("went deeper without --deep")
	}
	clear(requests)
	_, text, _ := runCLI(env, "bob", "--deep")
	if !strings.Contains(text, "bobby (нік)") || strings.Contains(text, "thirdnick (нік)") || !strings.Contains(text, "nyshka --type nick thirdnick") {
		t.Error(text)
	}
	for u, n := range requests {
		if n > 1 {
			t.Errorf("%s asked %d times", u, n)
		}
	}
	_, js, _ := runCLI(env, "bob", "--deep", "--json")
	if !strings.Contains(js, `"deeper": [`) || !strings.Contains(js, `"value": "bobby"`) {
		t.Error("no nested report in JSON")
	}
}

func TestPickDeepMixesKinds(t *testing.T) {
	var in []Seed
	for _, ip := range []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6"} {
		in = append(in, Seed{KindIP, ip})
	}
	in = append(in, Seed{KindNick, "bob"}, Seed{KindEmail, "a@b.dev"})
	got := pickDeep(in)
	if len(got) != 5 || !slices.Contains(got, Seed{KindNick, "bob"}) || !slices.Contains(got, Seed{KindEmail, "a@b.dev"}) {
		t.Errorf("%v", got)
	}
}

func TestManualLinks(t *testing.T) {
	for seed, want := range map[Seed]string{
		{KindNick, "bob"}: "https://www.instagram.com/bob/", {KindDomain, "example.com"}: "site%3Aexample.com",
		{KindIP, "1.1.1.1"}: "https://www.shodan.io/host/1.1.1.1", {KindEmail, "bob@example.com"}: "bob%40example.com",
		{KindPhone, "+380671234567"}: "https://t.me/+380671234567",
	} {
		links := ManualLinks(seed)
		if !slices.ContainsFunc(links, func(l Link) bool { return strings.Contains(l.URL, want) }) {
			t.Errorf("%v: no %s in %v", seed, want, links)
		}
	}
}
