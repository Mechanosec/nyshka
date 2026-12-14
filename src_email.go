package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"
)

func mailDomain(email string) string { return email[strings.LastIndex(email, "@")+1:] }

// onMailDomain builds the source for the domain of the email being checked.
func onMailDomain(name string, build func(domain string) Source) Source {
	return Source{Name: name, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		return build(mailDomain(seed.Value)).Run(ctx, env, seed)
	}}
}

func EmailSources() []Source {
	return []Source{
		{Name: "Розбір email", Local: true, Run: splitEmail},
		onMailDomain("DNS MX", mxSource),
		onMailDomain("SPF", func(d string) Source { return txtSource("SPF", "spf", d, "v=spf1") }),
		onMailDomain("DMARC", func(d string) Source { return txtSource("DMARC", "dmarc", "_dmarc."+d, "v=DMARC1") }),
		{Name: "Gravatar", Run: gravatar},
		{Name: "Have I Been Pwned", Run: hibp},
	}
}

func splitEmail(_ context.Context, _ *Env, seed Seed) ([]Finding, error) {
	out := []Finding{fact("mail_domain", mailDomain(seed.Value), "")}
	user, _, _ := strings.Cut(seed.Value, "@")
	user, _, _ = strings.Cut(user, "+")
	if nickRe.MatchString(user) {
		out = append(out, guess("nick", user, ""))
	}
	return out, nil
}

func gravatar(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, fmt.Sprintf("https://api.gravatar.com/v3/profiles/%x", sha256.Sum256([]byte(seed.Value))), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var p struct {
		Name     string `json:"display_name"`
		Profile  string `json:"profile_url"`
		Location string `json:"location"`
		Job      string `json:"job_title"`
		Accounts []struct {
			Label string `json:"service_label"`
			URL   string `json:"url"`
		} `json:"verified_accounts"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	var out []Finding
	for _, f := range [][2]string{{"profile", p.Profile}, {"name", p.Name}, {"location", p.Location}, {"job_title", p.Job}} {
		if f[1] != "" {
			out = append(out, fact(f[0], f[1], p.Profile))
		}
	}
	for _, a := range p.Accounts {
		out = append(out, fact("account", a.Label, a.URL))
	}
	return out, nil
}

func hibp(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	key := env.Getenv("NYSHKA_HIBP_KEY")
	if key == "" {
		return nil, ErrNoKey
	}
	r, err := env.Client.Get(ctx, "https://haveibeenpwned.com/api/v3/breachedaccount/"+url.PathEscape(seed.Value)+"?truncateResponse=false",
		map[string]string{"hibp-api-key": key})
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if r.Status == 401 {
		return nil, errBadKey
	}
	var breaches []struct {
		Name, BreachDate         string
		IsVerified, IsFabricated bool
	}
	if err := decode(r, &breaches); err != nil {
		return nil, err
	}
	var out []Finding
	for _, b := range breaches {
		add, value := fact, b.Name+" ("+b.BreachDate+")"
		if !b.IsVerified || b.IsFabricated {
			add, value = guess, value+", не підтверджено"
		}
		out = append(out, add("breach", value, "https://haveibeenpwned.com/"))
	}
	return out, nil
}
