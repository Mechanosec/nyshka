package main

import (
	"context"
	"regexp"
	"slices"
	"strings"
)

var githubNickRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// githubCommitEmails reads the authors of a nick's own commits in its recently pushed repositories:
// git puts there the address the person set, often a real one. Three repositories at most,
// since GitHub allows 60 requests an hour without a key.
func githubCommitEmails(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if !githubNickRe.MatchString(seed.Value) {
		return nil, nil
	}
	r, err := env.Client.Get(ctx, "https://api.github.com/users/"+seed.Value+"/repos?sort=pushed&per_page=10&type=owner", nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var repos []struct {
		Name string
		Fork bool
	}
	if err := decode(r, &repos); err != nil {
		return nil, err
	}
	repos = slices.DeleteFunc(repos, func(x struct {
		Name string
		Fork bool
	}) bool {
		return x.Fork // a fork holds other people's commits
	})
	var out []Finding
	for _, repo := range repos[:min(len(repos), 3)] {
		r, err := env.Client.Get(ctx, "https://api.github.com/repos/"+seed.Value+"/"+repo.Name+"/commits?author="+seed.Value+"&per_page=20", nil)
		if err != nil {
			return out, err
		}
		var commits []struct {
			URL    string `json:"html_url"`
			Commit struct{ Author struct{ Name, Email string } }
		}
		if decode(r, &commits) != nil {
			continue // an empty repository answers 409
		}
		for _, c := range commits {
			if mail := strings.ToLower(c.Commit.Author.Email); realEmail(mail) {
				out = append(out, guess("email", mail, c.URL))
			}
			if n := c.Commit.Author.Name; n != "" {
				out = append(out, guess("name", n, c.URL))
			}
		}
	}
	return onePerValue(out), nil
}
