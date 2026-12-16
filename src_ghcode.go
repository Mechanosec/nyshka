package main

import (
	"context"
	"net/url"
	"slices"

	"github.com/nyaruka/phonenumbers"
)

// githubCode looks for an email or a phone in public code on GitHub: CVs, configs and READMEs.
// GitHub searches code only for signed-in requests, so it needs the user's own token.
func githubCode(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if env.Getenv("NYSHKA_GITHUB_KEY") == "" {
		return nil, ErrNoKey
	}
	queries := []string{seed.Value}
	if seed.Kind == KindPhone {
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			national := onlyDigits(phonenumbers.Format(n, phonenumbers.NATIONAL)) // "0445550100", as people write it
			queries = slices.Compact(append([]string{national, onlyDigits(seed.Value)}, phoneFormats(n)...))
		}
	}
	var out []Finding
	for _, q := range queries[:min(len(queries), 4)] { // code search allows 10 requests a minute
		r, err := env.Client.Get(ctx, "https://api.github.com/search/code?per_page=20&q="+url.QueryEscape(`"`+q+`"`), nil)
		if err != nil {
			return out, err
		}
		if r.Status == 401 {
			return nil, errBadKey
		}
		var body struct {
			Items []struct {
				Path string
				URL  string `json:"html_url"`
				Repo struct {
					Name string `json:"full_name"`
				} `json:"repository"`
			}
		}
		if err := decode(r, &body); err != nil {
			return out, err
		}
		for _, it := range body.Items {
			out = append(out, guess("mention", it.Repo.Name+": "+it.Path, it.URL))
		}
	}
	return onePerValue(out), nil
}
