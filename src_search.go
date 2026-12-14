package main

import (
	"bytes"
	"context"
	"net/url"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

// searchQuery is an exact-match query; phones are searched in every common format.
func searchQuery(seed Seed) string {
	values := []string{seed.Value}
	if seed.Kind == KindPhone {
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			values = append(values, phoneFormats(n)...)
		}
	}
	return `"` + strings.Join(values, `" OR "`) + `"`
}

// SearchLinks returns ready-made queries to open by hand.
func SearchLinks(seed Seed) []Link {
	if seed.Kind != KindEmail && seed.Kind != KindPhone && seed.Kind != KindNick {
		return []Link{}
	}
	q := url.QueryEscape(searchQuery(seed))
	return []Link{
		{"Google", "https://www.google.com/search?q=" + q},
		{"Bing", "https://www.bing.com/search?q=" + q},
		{"DuckDuckGo", "https://duckduckgo.com/?q=" + q},
	}
}

const searchName = "Brave Search"

func SearchSource() Source {
	return Source{Name: searchName, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		key := env.Getenv("NYSHKA_SEARCH_KEY")
		if key == "" {
			return nil, ErrNoKey
		}
		r, err := env.Client.Get(ctx, "https://api.search.brave.com/res/v1/web/search?count=20&q="+url.QueryEscape(searchQuery(seed)),
			map[string]string{"X-Subscription-Token": key})
		if err != nil {
			return nil, err
		}
		if r.Status == 401 || bytes.Contains(r.Body, []byte("SUBSCRIPTION_TOKEN_INVALID")) {
			return nil, errBadKey
		}
		var body struct {
			Web struct{ Results []struct{ Title, URL string } }
		}
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		var out []Finding
		for _, p := range body.Web.Results {
			out = append(out, guess("mention", p.Title, p.URL))
		}
		return out, nil
	}}
}
