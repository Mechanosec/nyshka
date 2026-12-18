package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func searchEnv(key string, status int, body string, asked *[]string) *Env {
	return &Env{Getenv: withKey(key), Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query().Get("q")
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			q = string(b)
		}
		if asked != nil {
			*asked = append(*asked, r.URL.Host+" "+q)
		}
		return reply(status, body), nil
	})}
}

func TestSearchNeedsKey(t *testing.T) {
	if _, _, err := runSource(t, []Source{SearchSource()}, searchName, &Env{Client: stubClient(t, nil)}, mailSeed); err != ErrNoKey {
		t.Fatal(err)
	}
}

// Search engines loosen exact queries, so a page counts only if the number is visible in the result.
func TestSearchPhone(t *testing.T) {
	var asked []string
	body := `{"organic":[{"title":"Продам диван","link":"https://ads.example.com/1","snippet":"Олег, (044) 555-01-00, oleg@shop.example.com"},
		{"title":"Інше","link":"https://ads.example.com/2","snippet":"044 555 01 99"}]}`
	got, f, err := runSource(t, []Source{SearchSource()}, searchName, searchEnv("NYSHKA_SERPER_KEY", 200, body, &asked), phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=Продам диван: Олег, (044) 555-01-00, oleg@shop.example.com", "email=oleg@shop.example.com")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://ads.example.com/1" {
		t.Error(f[0])
	}
	all := strings.Join(asked, "\n")
	for _, want := range []string{"google.serper.dev", "044 555 01 00", "site:olx.ua", "site:facebook.com", "filetype:pdf"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in\n%s", want, all)
		}
	}
}

func TestSearchBrave(t *testing.T) {
	var asked []string
	body := `{"web":{"results":[{"title":"Team","url":"https://example.org/team","description":"Write to <strong>Bob@example.com</strong>"},{"title":"Noise","url":"https://example.org/x"}]}}`
	got, _, err := runSource(t, []Source{SearchSource()}, searchName, searchEnv("NYSHKA_SEARCH_KEY", 200, body, &asked), mailSeed)
	if err != nil || !strings.HasPrefix(asked[0], "api.search.brave.com ") {
		t.Fatal(asked, err)
	}
	wantList(t, got, "mention=Team: Write to Bob@example.com")
}

func TestPhoneSpellings(t *testing.T) {
	if q := searchQueries(Seed{KindPhone, "+380671234567"})[0]; q != `"+380671234567" OR "+380 67 123 4567" OR "067 123 4567" OR "067 123 45 67" OR "0671234567"` {
		t.Error(q)
	}
	if q := searchQueries(Seed{KindPhone, "+380800300466"})[0]; strings.Contains(q, "080 030") || !strings.Contains(q, `"0800 300 466"`) || !strings.Contains(q, `"0800300466"`) {
		t.Error(q)
	}
}

func TestSearchErrors(t *testing.T) {
	for _, c := range []struct {
		key    string
		status int
		body   string
		want   string
	}{
		{"NYSHKA_SEARCH_KEY", 422, `{"error":{"code":"SUBSCRIPTION_TOKEN_INVALID"}}`, errBadKey.Error()},
		{"NYSHKA_SERPER_KEY", 403, `{"message":"Unauthorized."}`, errBadKey.Error()},
		{"NYSHKA_SERPER_KEY", 400, `{"message":"Not enough credits"}`, "ліміт"},
	} {
		_, _, err := runSource(t, []Source{SearchSource()}, searchName, searchEnv(c.key, c.status, c.body, nil), mailSeed)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d: %v", c.status, err)
		}
	}
}

func TestSearchCountsHiddenPages(t *testing.T) {
	body := `{"organic":[{"title":"Інше","link":"https://ads.example.com/2","snippet":"044 555 01 99"}]}`
	r := RunAll(t.Context(), searchEnv("NYSHKA_SERPER_KEY", 200, body, nil), phoneSeed, []Source{SearchSource()})
	if s := r.Sources[0]; s.Status != Empty || !strings.Contains(s.Reason, "сторінок: 1") {
		t.Fatalf("%+v", s)
	}
	var text, html strings.Builder
	RenderText(&text, r)
	RenderHTML(&html, r)
	if !strings.Contains(text.String(), "сторінок: 1") || !strings.Contains(html.String(), "сторінок: 1") {
		t.Error(text.String())
	}
}

// One big OR query loses pages that Google finds by a single spelling.
func TestPhoneSpellingsAreSearchedSeparately(t *testing.T) {
	all := searchQueries(Seed{KindPhone, "+380671234567"})
	for _, want := range []string{`"+380671234567"`, `"067 123 45 67"`, `"067 123 4567"`, `"0671234567"`, `"+380 67 123 45 67"`, `"+38 067 123 45 67"`, `"067-123-45-67"`, `"(067) 123-45-67"`} {
		if !slices.Contains(all, want) {
			t.Errorf("no %s in %q", want, all)
		}
	}
	if foreign := searchQueries(Seed{KindPhone, "+12015550123"}); !slices.Contains(foreign, `"(201) 555-0123"`) {
		t.Error(foreign)
	}
}

func TestSearchShowsOnePageOnce(t *testing.T) {
	n := 0
	env := &Env{Getenv: withKey("NYSHKA_SERPER_KEY"), Client: fakeClient(func(*http.Request) (*http.Response, error) {
		n++ // Google gives the same page a new address each time
		return reply(200, fmt.Sprintf(`{"organic":[{"title":"Офіс 0445550100","link":"https://www.google.com/goto?url=%d"}]}`, n)), nil
	})}
	got, _, err := runSource(t, []Source{SearchSource()}, searchName, env, phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=Офіс 0445550100")
}

// An empty search says how much was asked, so "nothing" reads as a checked answer.
func TestSearchSaysWhatWasAsked(t *testing.T) {
	r := RunAll(t.Context(), searchEnv("NYSHKA_SERPER_KEY", 200, `{"organic":[]}`, nil), phoneSeed, []Source{SearchSource()})
	want := fmt.Sprintf("Google: запитів %d", len(searchQueries(phoneSeed)))
	if s := r.Sources[0]; s.Status != Empty || !strings.Contains(s.Reason, want) {
		t.Fatalf("%+v", s)
	}
}

// Serper's free plan refuses some quoted queries, such as a quoted domain; the same words
// without quotes are allowed, and the page filter still asks for the exact value.
func TestSearchRetriesWithoutQuotes(t *testing.T) {
	var asked []string
	env := &Env{Getenv: withKey("NYSHKA_SERPER_KEY"), Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var in struct{ Q string }
		json.Unmarshal(b, &in)
		asked = append(asked, in.Q)
		if strings.Contains(in.Q, `"`) {
			return reply(400, `{"message":"Query pattern not allowed for free accounts.","statusCode":400}`), nil
		}
		return reply(200, `{"organic":[{"title":"Shop","link":"https://www.instagram.com/example.com/","snippet":"Тел. 093"}]}`), nil
	})}
	env.Client.Backoff = 0
	got, _, err := runSource(t, []Source{SearchSource()}, searchName, env, Seed{KindDomain, "example.com"})
	if err != nil || len(got) == 0 {
		t.Fatal(got, err)
	}
	if !slices.Contains(asked, `@example.com`) || !slices.Contains(asked, `example.com -site:example.com`) {
		t.Errorf("%q", asked)
	}
}
