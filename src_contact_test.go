package main

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var mailSeed = Seed{KindEmail, "bob@example.com"}

func withKey(name string) func(string) string {
	return func(k string) string {
		if k == name {
			return "SECRET"
		}
		return ""
	}
}

func TestGravatar(t *testing.T) {
	// sha256("bob@example.com")
	const u = "https://api.gravatar.com/v3/profiles/5ff860bf1190596c7188ab851db691f0f3169c453936e9e1eba2f9a47f7a0018"
	body := `{"display_name":"Bob","profile_url":"https://gravatar.com/bob","location":"Kyiv","job_title":"","verified_accounts":[{"service_label":"GitHub","url":"https://github.com/bob"}]}`
	got, f, err := runSource(t, EmailSources(), "Gravatar", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})}, mailSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "profile=https://gravatar.com/bob", "name=Bob", "location=Kyiv", "account=GitHub")
	if f[3].Evidence[0].URL != "https://github.com/bob" {
		t.Error(f[3])
	}
	got, _, err = runSource(t, EmailSources(), "Gravatar", &Env{Client: stubClient(t, map[string]Response{u: {404, nil}})}, mailSeed)
	if err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestEmailNick(t *testing.T) {
	got, f, err := runSource(t, EmailSources(), "Розбір email", &Env{}, Seed{KindEmail, "bob+shop@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mail_domain=example.com", "nick=bob")
	if f[0].Level != Fact || f[1].Level != Hypothesis {
		t.Error(f)
	}
	got, _, _ = runSource(t, EmailSources(), "Розбір email", &Env{}, Seed{KindEmail, "o'hara@example.com"})
	wantList(t, got, "mail_domain=example.com")
}

func TestEmailDNS(t *testing.T) {
	env := &Env{DNS: fakeDNS{mx: []*net.MX{{Host: "mx.example.com."}}, txt: map[string][]string{
		"example.com": {"other", "v=spf1 -all"}, "_dmarc.example.com": {"v=DMARC1; p=none"}}}}
	for name, want := range map[string]string{"DNS MX": "mx=mx.example.com", "SPF": "spf=v=spf1 -all", "DMARC": "dmarc=v=DMARC1; p=none"} {
		got, _, err := runSource(t, EmailSources(), name, env, mailSeed)
		if err != nil {
			t.Error(err)
		}
		wantList(t, got, want)
	}
}

func TestHIBP(t *testing.T) {
	const name, u = "Have I Been Pwned", "https://haveibeenpwned.com/api/v3/breachedaccount/bob@example.com?truncateResponse=false"
	if _, _, err := runSource(t, EmailSources(), name, &Env{Client: stubClient(t, nil)}, mailSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	for _, c := range []struct {
		resp Response
		want []string
		err  error
	}{
		{Response{200, []byte(`[{"Name":"Adobe","BreachDate":"2013-10-04","IsVerified":true}]`)}, []string{"breach=Adobe (2013-10-04)"}, nil},
		{Response{404, nil}, nil, nil},
		{Response{401, nil}, nil, errBadKey},
	} {
		got, _, err := runSource(t, EmailSources(), name, &Env{Getenv: withKey("NYSHKA_HIBP_KEY"),
			Client: stubClient(t, map[string]Response{u: c.resp})}, mailSeed)
		if err != c.err {
			t.Errorf("%d: %v", c.resp.Status, err)
		}
		wantList(t, got, c.want...)
	}
}

func TestHIBPUnconfirmedBreach(t *testing.T) {
	for _, flags := range []string{`"IsVerified":false`, `"IsVerified":true,"IsFabricated":true`} {
		env := &Env{Getenv: withKey("NYSHKA_HIBP_KEY"), Client: fakeClient(func(*http.Request) (*http.Response, error) {
			return reply(200, `[{"Name":"X","BreachDate":"2020-01-01",`+flags+`}]`), nil
		})}
		_, f, err := runSource(t, EmailSources(), "Have I Been Pwned", env, mailSeed)
		if err != nil || len(f) != 1 || f[0].Level != Hypothesis {
			t.Errorf("%s: %+v, %v", flags, f, err)
		}
	}
}

func TestPhone(t *testing.T) {
	got, f, err := runSource(t, PhoneSources(), "Розбір номера", &Env{}, Seed{KindPhone, "+380671234567"})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "country=UA", "line_type=мобільний", "format=+380 67 123 4567", "format=067 123 4567", "format=067 123 45 67", "format=0671234567", "carrier=Kyivstar")
	if f[0].Level != Fact || f[6].Level != Hypothesis {
		t.Error(f)
	}
	got, _, _ = runSource(t, PhoneSources(), "Розбір номера", &Env{}, Seed{KindPhone, "+380441234567"})
	wantList(t, got, "country=UA", "line_type=стаціонарний", "region=м. Київ", "format=+380 44 123 4567", "format=044 123 4567", "format=044 123 45 67", "format=0441234567")
}

func TestSearchLinks(t *testing.T) {
	links := SearchLinks(Seed{KindPhone, "+380671234567"})
	if len(links) != 3 {
		t.Fatal(links)
	}
	for _, l := range links {
		u, err := url.Parse(l.URL)
		if err != nil || u.Query().Get("q") != `"+380671234567" OR "+380 67 123 4567" OR "067 123 4567" OR "067 123 45 67" OR "0671234567"` {
			t.Errorf("%s: %s", l.Title, l.URL)
		}
	}
	if u, _ := url.Parse(SearchLinks(mailSeed)[0].URL); u.Query().Get("q") != `"bob@example.com"` {
		t.Error(u)
	}
	if l := SearchLinks(Seed{KindDomain, "example.com"}); len(l) != 0 {
		t.Error(l)
	}
}

func TestBrave(t *testing.T) {
	const u = "https://api.search.brave.com/res/v1/web/search?count=20&q=%22bob%40example.com%22"
	src := []Source{SearchSource()}
	if _, _, err := runSource(t, src, "Brave Search", &Env{Client: stubClient(t, nil)}, mailSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	got, f, err := runSource(t, src, "Brave Search", &Env{Getenv: withKey("NYSHKA_SEARCH_KEY"), Client: stubClient(t, map[string]Response{
		u: {200, []byte(`{"web":{"results":[{"title":"Team","url":"https://example.org/team"}]}}`)}})}, mailSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=Team")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://example.org/team" || strings.Contains(f[0].Value, "SECRET") {
		t.Error(f)
	}
}

func TestBraveBadKey(t *testing.T) {
	env := &Env{Getenv: withKey("NYSHKA_SEARCH_KEY"), Client: fakeClient(func(*http.Request) (*http.Response, error) {
		return reply(422, `{"error":{"code":"SUBSCRIPTION_TOKEN_INVALID"}}`), nil
	})}
	if _, _, err := runSource(t, []Source{SearchSource()}, "Brave Search", env, mailSeed); err != errBadKey {
		t.Fatal(err)
	}
}
