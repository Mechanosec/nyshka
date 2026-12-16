package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	mailName      = "Реєстрації"
	sensitiveName = "Чутливі сайти"
)

// extendedSources run only when the user asks for them: they query sign-up checks
// or touch on sex life, dating, health and politics.
func extendedSources(seed Seed) []Source {
	switch seed.Kind {
	case KindEmail:
		return []Source{registrations(mailRules)}
	case KindNick:
		return append(siteSources(true), whatsMyName(sensitiveName, slices.Concat(wmnSensitive, moreSensitive)),
			Source{Name: "Fediverse", Run: fediSearch})
	}
	return nil
}

// mailRule asks a site whether an address is taken. Only such checks belong here:
// a sign-up, sign-in or password reset attempt may send a letter to the owner.
type mailRule struct {
	Site                  string // its home page
	Name, URL, Type, Body string // "{}" stands for the address
	Taken, Free           string // regexps
}

//go:embed emails.json
var mailJSON []byte

var mailRules = func() (out []mailRule) {
	if err := json.Unmarshal(mailJSON, &out); err != nil {
		panic("emails.json: " + err.Error())
	}
	return out
}()

func (m mailRule) taken(ctx context.Context, c *Client, email string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	link := strings.ReplaceAll(m.URL, "{}", url.QueryEscape(email))
	var r Response
	var err error
	if m.Body == "" {
		r, err = c.Get(ctx, link, nil)
	} else {
		value := url.QueryEscape(email)
		if m.Type == "application/json" {
			quoted, _ := json.Marshal(email)
			value = strings.Trim(string(quoted), `"`)
		}
		r, err = c.Post(ctx, link, []byte(strings.ReplaceAll(m.Body, "{}", value)), map[string]string{"Content-Type": m.Type})
	}
	if err != nil {
		return false, err
	}
	if err := r.Err(); err != nil {
		return false, err
	}
	taken, free := regexp.MustCompile(m.Taken).Match(r.Body), regexp.MustCompile(m.Free).Match(r.Body)
	if taken == free {
		return false, errors.New("незрозуміла відповідь")
	}
	return taken, nil
}

func registrations(rules []mailRule) Source {
	return Source{Name: mailName, Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		taken, errs := make([]bool, len(rules)), make([]error, len(rules))
		client := env.Client.staying()
		var wg sync.WaitGroup
		for i, rule := range rules {
			wg.Go(func() {
				if taken[i], errs[i] = rule.taken(ctx, client, seed.Value); taken[i] && errs[i] == nil {
					env.found(fact("signed_up", rule.Name, rule.Site))
				}
			})
		}
		wg.Wait()
		var out []Finding
		bad := 0
		for i, rule := range rules {
			if errs[i] != nil {
				bad++
			} else if taken[i] {
				out = append(out, fact("signed_up", rule.Name, rule.Site))
			}
		}
		if bad > 0 {
			return out, fmt.Errorf("без надійної відповіді сайтів: %d із %d", bad, len(rules))
		}
		return out, nil
	}}
}

// leakCheckSource names the breaches and the kinds of leaked data. Its public API has no contents.
var leakCheckSource = Source{Name: "LeakCheck", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://leakcheck.io/api/public?check="+url.QueryEscape(strings.TrimPrefix(seed.Value, "+")), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Success bool
		Error   string
		Fields  []string
		Sources []struct{ Name, Date string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.Success {
		if body.Error == "Not found" {
			return nil, nil
		}
		return nil, errors.New("джерело повернуло помилку")
	}
	const link = "https://leakcheck.io/"
	if seed.Kind == KindNick { // the same nick in different breaches is usually different people
		var names []string
		for _, s := range body.Sources[:min(10, len(body.Sources))] {
			names = append(names, s.Name)
		}
		if len(body.Sources) > len(names) {
			names = append(names, "…")
		}
		if len(names) == 0 {
			return nil, nil
		}
		return []Finding{guess("breach", fmt.Sprintf("збігів нік-витік: %d (%s)", len(body.Sources), strings.Join(names, ", ")), link)}, nil
	}
	var out []Finding
	catalog := breachCatalog(ctx, env)
	for _, s := range body.Sources {
		name := strings.ToLower(s.Name)
		if info, ok := catalog[name]; ok {
			out = append(out, info.finding())
			continue
		}
		if info, ok := catalog[strings.ReplaceAll(name, " ", "-")]; ok {
			out = append(out, info.finding())
			continue
		}
		if s.Date != "" {
			s.Name += " (" + s.Date + ")"
		}
		out = append(out, guess("breach", s.Name, link))
	}
	if len(body.Fields) > 0 {
		out = append(out, guess("leaked", strings.Join(body.Fields, ", "), link))
	}
	return out, nil
}}

// hudsonRock tells when a computer with this address was infected by a password stealer.
// The answer also holds parts of logins and passwords: they are not read.
func hudsonRock(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusBadRequest && strings.Contains(string(r.Body), "reserved domain") {
		return nil, nil
	}
	var body struct {
		Stealers []struct {
			Date string `json:"date_compromised"`
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Stealers == nil {
		return nil, errors.New("джерело повернуло помилку")
	}
	var out []Finding
	for _, s := range body.Stealers {
		date := day(s.Date)
		if date == "" {
			date = "дата невідома"
		}
		out = append(out, guess("infected", date, "https://www.hudsonrock.com/free-tools"))
	}
	return onePerValue(out), nil
}
