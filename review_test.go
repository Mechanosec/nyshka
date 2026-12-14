package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSeedMatcher(t *testing.T) {
	for _, c := range []struct {
		seed    Seed
		yes, no []string
	}{
		{phoneSeed, []string{"+380445550100", "tel 044 555 01 00.", "(044) 555-01-00", "+38 (044) 555-01-00", "044 555/01/00", "044‑555‑01‑00", "044 555 01 00", "/nummer/00380445550100"},
			[]string{"Артикул 9445550100123", "id 1445550100", "+1 445 550 100 22", "/1445550100", "04455501001", "10445550100"}},
		{Seed{KindPhone, "+376712345"}, []string{"+376 712 345"}, []string{"Order 99171234588", "712345"}},
		{Seed{KindPhone, "+12015550123"}, []string{"(201) 555-0123", "+1 201-555-0123"}, []string{"92015550123"}},
		{Seed{KindPhone, "+442071234567"}, []string{"+44 (0)20 7123 4567", "020 7123 4567"}, nil},
		{Seed{KindEmail, "bob@example.com"}, []string{"Bob@Example.com.", "<bob@example.com>"}, []string{"jimbob@example.com", "bob@example.com.ua", "x.bob@example.com"}},
		{Seed{KindNick, "ivan"}, []string{"@Ivan:", "x.com/ivan"}, []string{"Ivanov", "ivan_2", "diivan", "Іivan"}},
	} {
		m := seedMatcher(c.seed)
		for _, s := range c.yes {
			if !m.MatchString(s) {
				t.Errorf("%s not found in %q", c.seed.Value, s)
			}
		}
		for _, s := range c.no {
			if m.MatchString(s) {
				t.Errorf("%s wrongly found in %q", c.seed.Value, s)
			}
		}
	}
}

func TestLookupServiceIsNotAnAccount(t *testing.T) {
	got := CrossLinks([]Finding{{"account", "GitHub", Hypothesis, []Evidence{{Source: "GitHub", URL: "https://github.com/ivan"}}},
		{"link", "https://github.com/ivan", Hypothesis, []Evidence{{Source: "My API", URL: "https://api.test/"}}}})
	if len(got) != 0 {
		t.Error(got)
	}
}

func runCustom(t *testing.T, c Custom, key string, status int, body string, seen *string) ([]string, error) {
	env := &Env{Getenv: func(string) string { return key }, Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = r.URL.String()
		}
		return reply(status, body), nil
	})}
	got, _, err := runSource(t, []Source{c.source()}, c.Name, env, phoneSeed)
	return got, err
}

func TestCustomNeverHidesFailure(t *testing.T) {
	c := Custom{Name: "A", Kinds: []Kind{KindPhone}, URL: "https://a.test?n={digits}", Fields: []Field{{"joined", "date"}, {"link", "site"}}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	var link string
	got, err := runCustom(t, c, "", 200, `{"date":"2020-01-02 10:11:12","site":"example.com"}`, &link)
	if err != nil || link != "https://a.test?n=380445550100" {
		t.Error(link, err)
	}
	wantList(t, got, "joined=2020-01-02", "link=example.com")
	got, _ = runCustom(t, c, "", 200, `{"date":2015}`, nil)
	wantList(t, got, "joined=2015")
	if _, err := runCustom(t, c, "", 200, `{"success":false,"error":{"info":"invalid access key"}}`, nil); err == nil {
		t.Error("an error answer looks empty")
	}
	if got, err := runCustom(t, c, "", 200, `{"date":null,"site":""}`, nil); err != nil || len(got) != 0 {
		t.Error("empty values are an empty answer", got, err)
	}
	if _, err := runCustom(t, c, "", 404, ``, nil); err == nil {
		t.Error("a wrong address looks empty")
	}
}

func TestCustomKeyIsCutFromAnswer(t *testing.T) {
	c := Custom{Name: "A", Kinds: []Kind{KindPhone}, URL: "https://a.test/{}?k={key}", Fields: []Field{{"self", "self"}}}
	got, err := runCustom(t, c, "SE CRET", 200, `{"self":"https://a.test/?k=SE+CRET&raw=SE CRET"}`, nil)
	if err != nil || len(got) != 1 || strings.Contains(got[0], "CRET") {
		t.Error(got, err)
	}
	if s := (Custom{URL: "https://a.test/v1?key=PASTED"}).Shown(); strings.Contains(s, "PASTED") {
		t.Error(s)
	}
}

func TestBadRedirectHidesKey(t *testing.T) {
	c := fakeClient(func(r *http.Request) (*http.Response, error) {
		resp := reply(302, "")
		resp.Header.Set("Location", "https://a.test/%zz?"+r.URL.RawQuery)
		resp.Request = r
		return resp, nil
	})
	if _, err := c.Get(context.Background(), "https://a.test/?k=SECRET", nil); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(err)
	}
}

func TestTwoProcessesKeepBothKeys(t *testing.T) {
	d := t.TempDir()
	a, b := &Store{Config: d}, &Store{Config: d}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() { a.SetKey("a"+string(rune('A'+i)), "1") })
		wg.Go(func() { b.SetKey("b"+string(rune('A'+i)), "1") })
	}
	wg.Wait()
	if k, err := a.Keys(); err != nil || len(k) != 80 {
		t.Error(len(k), err)
	}
}

func TestServiceIsNotHalfSaved(t *testing.T) {
	s := testStore(t)
	os.MkdirAll(s.Config, 0o700)
	os.WriteFile(filepath.Join(s.Config, "keys.json"), []byte("{"), 0o600)
	if err := s.SaveService(goodCustom(), "key"); err == nil {
		t.Error("no error")
	}
	if l, _ := s.Services(); len(l) != 0 {
		t.Error(l)
	}
}

func TestUICustomKeyCanBeAddedLater(t *testing.T) {
	u := newUI(t, nil)
	c := goodCustom()
	u.s.store.SaveService(c, "")
	u.send("POST", "/keys", url.Values{"name": {c.keyName()}, "value": {"later"}}, nil)
	if u.s.env.Getenv(c.keyName()) != "later" {
		t.Error("not saved")
	}
	u.send("POST", "/keys", url.Values{"name": {"custom:unknown"}, "value": {"x"}}, nil)
	if k, _ := u.s.store.Keys(); len(k) != 1 {
		t.Error(k)
	}
}

func TestTrialAcceptsAnyTickedKind(t *testing.T) {
	u := newUI(t, fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, `{"a":"b"}`), nil }))
	form := url.Values{"name": {"A"}, "kind": {"nick", "email"}, "url": {"https://a.test/{}"}, "test": {"bob@example.com"}}
	if w := u.send("POST", "/services/try", form, nil); w.Code != 200 {
		t.Error(w.Body)
	}
}

func TestLaunchFileIsPrivate(t *testing.T) {
	u := newUI(t, nil)
	path, err := u.s.launchFile("8080")
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	b, _ := os.ReadFile(path)
	if fi.Mode().Perm() != 0o600 || !strings.Contains(string(b), u.s.host+":8080/?token="+u.s.launch) {
		t.Error(fi.Mode(), string(b))
	}
}

func TestKtoZvonilOrder(t *testing.T) {
	page := `<script type="application/ld+json">{"@graph":[{"@type":"Product","aggregateRating":{"reviewCount":3}},{"@type":"ItemPage","name":"x — кто звонил? Спам","about":{"identifier":"380445550100"}}]}</script>`
	got, _, _ := runSource(t, PhoneSources(), "КтоЗвонил", phoneEnv(200, page, nil), phoneSeed)
	wantList(t, got, "rating=КтоЗвонил: Спам, відгуків 3")
}

func TestCallInsiderBlocksStayApart(t *testing.T) {
	page := `<h2 id="number-variants"><i>044 555 0100</i></h2><div class="profile-block"><p>без назви</p></div><div class="profile-block phonebook"><h3>Оля</h3></div>`
	got, _, _ := runSource(t, PhoneSources(), "Call Insider", phoneEnv(200, page, nil), phoneSeed)
	wantList(t, got, "phone_name=Оля")
	other := strings.Replace(page, "0100", "0199", 1)
	if _, _, err := runSource(t, PhoneSources(), "Call Insider", phoneEnv(200, other, nil), phoneSeed); err == nil {
		t.Error("a page about another number was accepted")
	}
}
