package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func one(t *testing.T, sources []Source, name string, seed Seed, status int, body string) ([]string, []Finding, error) {
	t.Helper()
	return runSource(t, sources, name, &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(status, body), nil })}, seed)
}

func TestKeyserver(t *testing.T) {
	body := "info:1:3\npub:AA11:1:4096:1336770936::\nuid:Bob%20Stone <bob@example.com>:1::\nuid:Bob (work) <b.stone@corp.example.org>:1::\n" +
		"pub:BB22:1:4096:1::\nuid:Eve <notbob@example.com>:1::\n"
	got, f, err := one(t, EmailSources(), "Ubuntu Keyserver", mailSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "name=Bob Stone", "name=Bob", "email=b.stone@corp.example.org")
	if f[0].Level != Hypothesis { // anyone can upload a key with any name
		t.Error(f[0])
	}
	if got, _, err := one(t, EmailSources(), "Ubuntu Keyserver", mailSeed, 404, "Not Found"); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestXposedOrNot(t *testing.T) {
	got, _, err := one(t, EmailSources(), "XposedOrNot", mailSeed, 200, `{"breaches":[["Canva","Bitly"]]}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "breach=Canva", "breach=Bitly")
	for _, status := range []int{200, 404} {
		if got, _, err := one(t, EmailSources(), "XposedOrNot", mailSeed, status, `{"Error":"Not found","email":null}`); err != nil || len(got) != 0 {
			t.Error(got, err)
		}
	}
	if _, _, err := one(t, EmailSources(), "XposedOrNot", mailSeed, 200, `{"Error":"Slow down"}`); err == nil {
		t.Error("an error looks like a clean address")
	}
}

func TestLaunchpadAndNpm(t *testing.T) {
	got, _, err := one(t, EmailSources(), "Launchpad", mailSeed, 200, `{"entries":[{"name":"bobs","display_name":"Bob Stone","web_link":"https://launchpad.net/~bobs","is_team":false},{"name":"team","is_team":true}]}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "account=Launchpad", "nick=bobs", "name=Bob Stone")
	got, _, err = one(t, EmailSources(), "npm", mailSeed, 200, `{"objects":[{"package":{"name":"a","maintainers":[{"email":"Bob@example.com","username":"bobs"},{"email":"eve@example.com","username":"eve"}]}},{"package":{"name":"b","maintainers":[{"email":"bob@example.com","username":"bobs"}]}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "nick=bobs")
}

func TestStopForumSpam(t *testing.T) {
	got, _, err := one(t, EmailSources(), "StopForumSpam", mailSeed, 200, `{"success":1,"email":{"appears":1,"frequency":3,"lastseen":"2026-10-31 11:47:01"}}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "spam=скарг: 3, остання 2026-10-31")
	if got, _, err := one(t, IPSources(), "StopForumSpam", ipSeed, 200, `{"success":1,"ip":{"appears":0,"frequency":0}}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := one(t, IPSources(), "StopForumSpam", ipSeed, 200, `{"success":0,"error":"limit"}`); err == nil {
		t.Error("an error looks clean")
	}
}

func TestIPExtras(t *testing.T) {
	got, f, err := one(t, IPSources(), "ipwho.is", ipSeed, 200, `{"success":true,"country":"Germany","region":"Berlin","city":"Berlin","connection":{"isp":"Net GmbH"}}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "location=Berlin, Germany", "org=Net GmbH")
	if f[0].Level != Hypothesis {
		t.Error("geolocation is a guess")
	}
	if got, _, err := one(t, IPSources(), "ipwho.is", ipSeed, 200, `{"success":false,"message":"Reserved range"}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	got, _, _ = one(t, IPSources(), "GreyNoise", ipSeed, 200, `{"noise":true,"riot":false,"classification":"malicious","name":"unknown","last_seen":"2026-12-01"}`)
	wantList(t, got, "tag=сканує інтернет, malicious (2026-12-01)")
	if got, _, err := one(t, IPSources(), "GreyNoise", ipSeed, 404, `{"noise":false,"riot":false,"message":"IP not observed scanning the internet."}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	// The search matches prefixes: 1.1.1.10 is another server.
	got, _, _ = one(t, IPSources(), "Tor", ipSeed, 200, `{"relays":[{"nickname":"other","or_addresses":["1.1.1.10:443"]},{"nickname":"mine","or_addresses":["1.1.1.1:443"],"flags":["Exit","Running"]}]}`)
	wantList(t, got, "tag=вузол Tor mine, вихідний")
}

func TestSubdomainCenter(t *testing.T) {
	got, f, err := one(t, DomainSources("example.com"), "Subdomain Center", Seed{KindDomain, "example.com"}, 200, `["a.example.com","evil.org","a.example.com"]`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=a.example.com")
	if f[0].Level != Hypothesis {
		t.Error("unverified names are guesses")
	}
}

func wmnEnv(answer func(host, path string) (int, string)) *Env {
	return &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		status, body := answer(r.URL.Host, r.URL.Path)
		resp := reply(status, body)
		if status == 302 {
			resp.Header.Set("Location", "https://home.test/")
		}
		return resp, nil
	})}
}

func TestWhatsMyName(t *testing.T) {
	rule := func(name, check string) wmnSite {
		return wmnSite{Name: name, Check: check, FoundCode: 200, Found: "profile", AbsentCode: 302}
	}
	list := []wmnSite{rule("Good", "https://good.test/{account}"), rule("Missing", "https://missing.test/{account}"),
		rule("Yes to all", "https://yes.test/{account}"), rule("Blocked", "https://blocked.test/{account}"), rule("Host", "https://{account}.host.test/")}
	env := wmnEnv(func(host, path string) (int, string) {
		switch {
		case host == "home.test":
			t.Error("a redirect was followed")
		case host == "good.test" && path == "/ivan_dev", host == "yes.test":
			return 200, "profile"
		case host == "blocked.test":
			return 403, "robot?"
		}
		return 302, ""
	})
	got, f, err := runSource(t, []Source{whatsMyName(list)}, wmnName, env, Seed{KindNick, "ivan_dev"})
	wantList(t, got, "account=Good")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://good.test/ivan_dev" {
		t.Error(f[0])
	}
	if err == nil || !strings.Contains(err.Error(), "2 із 4") { // ivan_dev cannot be a host name
		t.Error(err)
	}
}

func TestWMNListIsClean(t *testing.T) {
	if len(wmnSites) < 200 {
		t.Fatalf("only %d sites", len(wmnSites))
	}
	for _, s := range wmnSites {
		if !s.allowed() || !strings.Contains(s.Check, "{account}") || webURL(s.profile("bob")) == "" {
			t.Errorf("%s must not be in the list", s.Name)
		}
	}
	for _, bad := range []wmnSite{{Check: "https://a.test/register/validate?u={account}"}, {Check: "https://auth.a.test/{account}"}, {Check: "http://a.test/{account}"},
		{Check: "https://a.test/{account}", Category: "health"}, {Check: "https://a.test/{account}", Protection: []string{"captcha"}}} {
		if bad.Found = "x"; bad.allowed() {
			t.Errorf("%+v", bad)
		}
	}
	for _, name := range []string{"HudsonRock", "Discord (Invite)"} { // stolen data; servers, not people
		if slices.ContainsFunc(wmnSites, func(s wmnSite) bool { return s.Name == name }) {
			t.Error(name, "is in the list")
		}
	}
	if !(wmnSite{Check: "https://a.test/author/{account}", Found: "x"}).allowed() {
		t.Error("an author page is not a form")
	}
	if !slices.ContainsFunc(builtInSources(Seed{KindNick, "bob"}), func(s Source) bool { return s.Name == wmnName }) {
		t.Error("not connected")
	}
}
