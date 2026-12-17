package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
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
		{Name: "GitHub, коміти", Run: githubCommits},
		{Name: "GitHub, профілі", Run: githubUsers},
		{Name: "OpenPGP", Run: pgpKey},
		{Name: "Wikidata", Run: wikidata},
		{Name: "OpenStreetMap", Timeout: 60 * time.Second, Run: openStreetMap},
		{Name: "Ubuntu Keyserver", Run: ubuntuKeys},
		{Name: "Launchpad", Run: launchpad},
		{Name: "npm", Run: npm},
		{Name: "XposedOrNot", Run: xposedOrNot},
		leakCheckSource,
		{Name: "Hudson Rock", Run: hudsonRock},
		stopForumSpam("email"),
		{Name: "Have I Been Pwned", Run: hibp},
		{Name: "mail-archive", Run: mailArchive},
		{Name: "ORCID", Run: orcid},
		{Name: "Duolingo", Run: duolingo},
		{Name: "GitHub, код", Run: githubCode},
		{Name: "Intelligence X", Run: intelx},
	}
}

// roleMailboxes belong to a company, not to a person with such a nick.
var roleMailboxes = strings.Fields("abuse admin billing contact hello help hr info jobs mail marketing media news no-reply noreply office postmaster press root sales security service support team test webmaster")

func splitEmail(_ context.Context, env *Env, seed Seed) ([]Finding, error) {
	out := []Finding{fact("mail_domain", mailDomain(seed.Value), "")}
	user, _, _ := strings.Cut(seed.Value, "@")
	user, _, _ = strings.Cut(user, "+")
	if nickRe.MatchString(user) && !slices.Contains(roleMailboxes, user) {
		out = append(out, guess("nick", user, ""))
		if base := digitsRe.ReplaceAllString(user, ""); base != user && len(base) >= 4 && !env.Exact {
			variant := guess("nick", base, "")
			variant.Evidence[0].Source = similarName // stamp keeps a source that is set
			out = append(out, variant)
		}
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

// githubCommits finds public commits signed with the email. Git does not verify
// the author field, so the result is a hypothesis.
func githubCommits(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.github.com/search/commits?per_page=20&q="+url.QueryEscape("author-email:"+seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Incomplete bool `json:"incomplete_results"`
		Items      []struct {
			URL    string `json:"html_url"`
			Author *struct{ Login string }
			Commit struct{ Author struct{ Name, Email string } }
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range body.Items {
		// The search is loose and may return commits of other people.
		if !strings.EqualFold(c.Commit.Author.Email, seed.Value) {
			continue
		}
		if n := c.Commit.Author.Name; n != "" {
			out = append(out, guess("name", n, c.URL))
		}
		if c.Author != nil && c.Author.Login != "" {
			out = append(out, guess("nick", c.Author.Login, c.URL), guess("account", "GitHub", "https://github.com/"+c.Author.Login))
		}
		if repo, _, ok := strings.Cut(c.URL, "/commit/"); ok {
			out = append(out, guess("repo", strings.TrimPrefix(repo, "https://github.com/"), repo))
		}
	}
	if body.Incomplete && len(out) == 0 {
		return nil, errors.New("пошук не завершено")
	}
	return onePerValue(out), nil
}

// onePerValue keeps the first link for each value: twenty commits prove no more than one.
func onePerValue(in []Finding) []Finding {
	out := Merge(in)
	for i := range out {
		out[i].Evidence = out[i].Evidence[:1]
	}
	return out
}

func pgpKey(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://keys.openpgp.org/vks/v1/by-email/" + url.PathEscape(seed.Value)
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	return []Finding{fact("pgp_key", "є", link)}, nil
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
		out = append(out, add("breach", value, "https://haveibeenpwned.com/Breach/"+url.PathEscape(b.Name)))
	}
	return out, nil
}
