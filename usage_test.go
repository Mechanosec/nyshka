package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Every request to a paid API is counted under its key; free account calls are not.
func TestClientCountsPaidRequests(t *testing.T) {
	c := fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, "{}"), nil })
	var spent []string
	c.Spend = func(name string) { spent = append(spent, name) }
	ctx := context.Background()
	c.Post(ctx, "https://google.serper.dev/search", []byte("{}"), nil)
	c.Get(ctx, "https://google.serper.dev/account", nil)
	c.Get(ctx, "https://api.shodan.io/shodan/host/1.1.1.1?key=k", nil)
	c.Get(ctx, "https://api.shodan.io/api-info?key=k", nil)
	c.Get(ctx, "https://internetdb.shodan.io/1.1.1.1", nil)
	c.Get(ctx, "https://www.ipqualityscore.com/api/json/phone/k/1", nil)
	c.Get(ctx, "https://www.ipqualityscore.com/api/json/account/k", nil)
	c.Get(ctx, "https://lookups.twilio.com/v2/PhoneNumbers/%2B1", nil)
	c.Get(ctx, "https://haveibeenpwned.com/api/v3/breachedaccount/a", nil)
	c.Get(ctx, "https://api.search.brave.com/res/v1/web/search?q=a", nil)
	wantList(t, spent, "NYSHKA_SERPER_KEY", "NYSHKA_SHODAN_KEY", "NYSHKA_IPQS_KEY", "NYSHKA_TWILIO_KEY", "NYSHKA_HIBP_KEY", "NYSHKA_SEARCH_KEY")
}

func TestStoreCountsByMonth(t *testing.T) {
	s := testStore(t)
	s.Spend("NYSHKA_IPQS_KEY")
	s.Spend("NYSHKA_IPQS_KEY")
	s.Spend("NYSHKA_SHODAN_KEY")
	u, err := s.Usage()
	if err != nil {
		t.Fatal(err)
	}
	month := time.Now().Format("2006-01")
	if u["NYSHKA_IPQS_KEY"][month] != 2 || u["NYSHKA_SHODAN_KEY"][month] != 1 {
		t.Error(u)
	}
	var none *Store
	none.Spend("x") // no folder: nothing to count in, and no crash
}

func TestBalances(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"NYSHKA_IPQS_KEY":   {`{"success":true,"credits":995,"usage":5,"phone_usage":4}`, "лишилось кредитів: 995 · витрачено за цикл: 5, з них на номери: 4"},
		"NYSHKA_SHODAN_KEY": {`{"plan":"dev","query_credits":97,"scan_credits":100,"usage_limits":{"query_credits":100,"scan_credits":100}}`, "план dev · запитів лишилось: 97 із 100 · сканувань лишилось: 100 із 100"},
		"NYSHKA_HIBP_KEY":   {`{"SubscriptionName":"Core 1","SubscribedUntil":"2027-01-17T00:00:00","Rpm":10}`, "план Core 1 до 2027-01-17 · до 10 запитів на хвилину"},
		"NYSHKA_SERPER_KEY": {`{"balance":2481,"rateLimit":5}`, "лишилось запитів: 2481"},
	} {
		s := find(t, name)
		env := &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, c.body), nil })}
		if got, err := s.balance(context.Background(), env, "k"); err != nil || got.Error() != c.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if find(t, "NYSHKA_SEARCH_KEY").balance != nil {
		t.Error("Brave has no documented balance")
	}
}

func find(t *testing.T, name string) Service {
	for _, s := range services {
		if s.Key == name {
			return s
		}
	}
	t.Fatal("no service", name)
	return Service{}
}

func TestServicesPageShowsUsage(t *testing.T) {
	var b strings.Builder
	k := keyState{Service: find(t, "NYSHKA_IPQS_KEY"), Tail: "…abcd", Spent: 3, Balance: "лишилось кредитів: 997"}
	if err := uiTmpls["uk"].ExecuteTemplate(&b, "services", map[string]any{"Title": "Сервіси", "Data": map[string]any{"Built": []keyState{k}}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Цього місяця nyshka зробила запитів: <b>3</b>", "За даними сервісу: лишилось кредитів: 997"} {
		if !strings.Contains(b.String(), want) {
			t.Error("no", want)
		}
	}
}

// A GitHub token, if the user added one, goes with every GitHub API request and nowhere else.
func TestGitHubToken(t *testing.T) {
	var auth []string
	c := fakeClient(func(r *http.Request) (*http.Response, error) {
		auth = append(auth, r.Header.Get("Authorization"))
		return reply(200, "{}"), nil
	})
	c.Getenv = func(k string) string {
		if k == "NYSHKA_GITHUB_KEY" {
			return "ghp_x"
		}
		return ""
	}
	c.Get(context.Background(), "https://api.github.com/users/bob", nil)
	c.Get(context.Background(), "https://github.com/bob.keys", nil)
	c.Get(context.Background(), "https://api.github.com.evil.test/", nil)
	wantList(t, auth, "Bearer ghp_x", "", "")
	if find(t, "NYSHKA_GITHUB_KEY").Cost[0] == "" {
		t.Error("no price")
	}
}
