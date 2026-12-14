package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/nyaruka/phonenumbers"
)

const (
	searchName  = "Пошук у вебі"
	adSites     = "(site:olx.ua OR site:prom.ua OR site:work.ua OR site:dom.ria.com OR site:auto.ria.com)"
	socialSites = "(site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:t.me OR site:x.com OR site:tiktok.com)"
	documents   = "(filetype:pdf OR filetype:docx OR filetype:xlsx)"
)

// searchQueries are exact-match queries; phones are searched in every common spelling.
func searchQueries(seed Seed) []string {
	values := []string{seed.Value}
	extra := []string{documents}
	switch seed.Kind {
	case KindNick:
		extra = []string{socialSites}
	case KindPhone:
		extra = []string{adSites, socialSites, documents}
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			values = append(values, phoneFormats(n)...)
		}
	}
	phrase := `"` + strings.Join(values, `" OR "`) + `"`
	out := []string{phrase}
	for _, e := range extra {
		out = append(out, "("+phrase+") "+e)
	}
	return out
}

type page struct{ Title, URL, Text string }

// shows reports whether the result itself contains the seed: search engines loosen exact queries.
func (p page) shows(seed Seed) bool {
	text := strings.ToLower(p.Title + " \n " + p.Text + " \n " + p.URL)
	if seed.Kind != KindPhone {
		return strings.Contains(text, strings.ToLower(seed.Value))
	}
	n, err := phonenumbers.Parse(seed.Value, "")
	return err == nil && strings.Contains(digitGapRe.ReplaceAllString(text, "$1"), phonenumbers.GetNationalSignificantNumber(n))
}

var digitGapRe = regexp.MustCompile(`(\d)[ \x{a0}().\-–]+`)

// SearchSource uses Google through Serper, or Brave if only its key is set.
func SearchSource() Source {
	return Source{Name: searchName, Timeout: 30 * time.Second, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		search, key := serper, env.Getenv("NYSHKA_SERPER_KEY")
		if key == "" {
			search, key = brave, env.Getenv("NYSHKA_SEARCH_KEY")
		}
		if key == "" {
			return nil, fmt.Errorf("%w NYSHKA_SERPER_KEY, див. README", ErrNoKey)
		}
		var out []Finding
		seen := map[string]bool{}
		for i, q := range searchQueries(seed) {
			if i > 0 { // free plans allow about one request per second
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(env.Client.Backoff):
				}
			}
			pages, err := search(ctx, env, key, q)
			if err != nil {
				return out, err // what was found so far stays in the report
			}
			for _, p := range pages {
				p.Title, p.Text = plainText(p.Title), plainText(p.Text)
				if seen[p.URL] || !p.shows(seed) {
					continue
				}
				seen[p.URL] = true
				value := p.Title
				if p.Text != "" {
					value += ": " + p.Text
				}
				out = append(out, guess("mention", value, p.URL))
				if seed.Kind == KindPhone { // an address next to the number is often its owner's
					for _, e := range findEmails(p.Text) {
						out = append(out, guess("email", e, p.URL))
					}
				}
			}
		}
		return out, nil
	}}
}

func serper(ctx context.Context, env *Env, key, query string) ([]page, error) {
	in, err := json.Marshal(map[string]string{"q": query, "gl": "ua", "hl": "uk"})
	if err != nil {
		return nil, err
	}
	r, err := env.Client.Post(ctx, "https://google.serper.dev/search", in, map[string]string{"X-API-KEY": key, "Content-Type": "application/json"})
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
		return nil, errBadKey
	}
	if bytes.Contains(r.Body, []byte("Not enough credits")) {
		return nil, errors.New("вичерпано ліміт ключа")
	}
	var body struct {
		Organic []struct{ Title, Link, Snippet string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []page
	for _, o := range body.Organic {
		out = append(out, page{o.Title, o.Link, o.Snippet})
	}
	return out, nil
}

func brave(ctx context.Context, env *Env, key, query string) ([]page, error) {
	r, err := env.Client.Get(ctx, "https://api.search.brave.com/res/v1/web/search?count=20&q="+url.QueryEscape(query),
		map[string]string{"X-Subscription-Token": key})
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusUnauthorized || bytes.Contains(r.Body, []byte("SUBSCRIPTION_TOKEN_INVALID")) {
		return nil, errBadKey
	}
	var body struct {
		Web struct {
			Results []struct{ Title, URL, Description string }
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []page
	for _, p := range body.Web.Results {
		out = append(out, page{p.Title, p.URL, p.Description})
	}
	return out, nil
}
