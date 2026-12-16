package main

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"time"
)

const (
	wmnName    = "WhatsMyName"
	moreName   = "Sherlock і Maigret"
	wmnWorkers = 30
)

// wmnSite is one rule of the WhatsMyName project: the page of an existing nick answers
// with e_code and contains e_string, the page of a missing one with m_code and m_string.
type wmnSite struct {
	Name       string            `json:"name"`
	Check      string            `json:"uri_check"`
	Pretty     string            `json:"uri_pretty,omitempty"`
	FoundCode  int               `json:"e_code"`
	Found      string            `json:"e_string"`
	AbsentCode int               `json:"m_code"`
	Absent     string            `json:"m_string"`
	Strip      string            `json:"strip_bad_char,omitempty"`
	Nick       string            `json:"nick,omitempty"` // regexp of nicks the site allows
	Known      []string          `json:"known"`
	Category   string            `json:"cat"`
	Post       string            `json:"post_body,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Protection []string          `json:"protection,omitempty"`
	Valid      *bool             `json:"valid,omitempty"`
}

// wmn.json holds only the sites that passed TestUpdateWMN.
//
//go:embed wmn.json
var wmnJSON []byte

// more.json holds the sites of Maigret and Sherlock that passed TestUpdateMore.
//
//go:embed more.json
var moreJSON []byte

var (
	wmnSites, wmnSensitive   = loadSites(wmnJSON)
	moreSites, moreSensitive = loadSites(moreJSON)
)

func loadSites(data []byte) (plain, sensitive []wmnSite) {
	var file struct{ Sites []wmnSite }
	if err := json.Unmarshal(data, &file); err != nil {
		panic("site list: " + err.Error())
	}
	for _, s := range file.Sites {
		if slices.ContainsFunc(sites, func(x Site) bool { return strings.EqualFold(x.Name, s.Name) }) {
			continue // checked by our own rule, which also reads the profile
		}
		if s.sensitive() {
			sensitive = append(sensitive, s)
		} else {
			plain = append(plain, s)
		}
	}
	return plain, sensitive
}

var (
	hostNickRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// Addresses of sign-up and sign-in forms are off limits.
	formRe = regexp.MustCompile(`(?i)regist|sign-?up|sign-?in|validate|username.?available|check_?user|user/exist|//auth|/auth/|authapi|//login\.`)
)

// allowed reports whether nyshka may use the rule: no forms, no bot protection,
// no pretending to be a browser.
func (s wmnSite) allowed() bool {
	switch s.Name {
	case "HudsonRock", "Discord (Invite)": // a database of stolen data; servers instead of people
		return false
	}
	return strings.HasPrefix(s.Check, "https://") && s.Post == "" && len(s.Protection) == 0 && len(s.Headers) == 0 &&
		(s.Valid == nil || *s.Valid) && s.Found != "" && !formRe.MatchString(s.Check)
}

// sensitive sites reveal sex life, health, religion or politics, so they are checked only on request.
func (s wmnSite) sensitive() bool {
	return slices.Contains([]string{"xx NSFW xx", "dating", "health", "political", "religion"}, s.Category)
}

// accepts is false for nicks the site cannot have.
func (s wmnSite) accepts(nick string) bool {
	host, _, _ := strings.Cut(strings.TrimPrefix(s.Check, "https://"), "/")
	return regexp.MustCompile(s.Nick).MatchString(nick) && (s.Strip == "" || !strings.ContainsAny(nick, s.Strip)) && (!strings.Contains(host, "{account}") || hostNickRe.MatchString(nick))
}

func (s wmnSite) profile(nick string) string {
	link := s.Pretty
	if link == "" {
		link = s.Check
	}
	return strings.ReplaceAll(link, "{account}", url.PathEscape(nick))
}

// has also returns the page. "{account}" in Found stands for the nick itself.
func (s wmnSite) has(ctx context.Context, c *Client, nick string) (bool, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	r, err := c.Get(ctx, strings.ReplaceAll(s.Check, "{account}", url.PathEscape(nick)), nil)
	if err != nil {
		return false, nil, err
	}
	contains := func(text string) bool {
		if text == "{account}" {
			return bytes.Contains(bytes.ToLower(r.Body), []byte(strings.ToLower(nick)))
		}
		return bytes.Contains(r.Body, []byte(text))
	}
	switch {
	case r.Status == s.AbsentCode && s.Absent != "" && contains(s.Absent):
		return false, r.Body, nil
	case r.Status == s.FoundCode && contains(s.Found):
		return true, r.Body, nil
	case r.Status == s.AbsentCode && s.AbsentCode != s.FoundCode:
		return false, r.Body, nil
	}
	return false, nil, errors.New("незрозуміла відповідь")
}

// staying returns a client that does not follow redirects: for many sites a redirect means "no such user".
func (c *Client) staying() *Client {
	h := *c.HTTP
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{HTTP: &h, Backoff: c.Backoff}
}

// whatsMyName checks hundreds of sites as one source.
func whatsMyName(name string, list []wmnSite) Source {
	return Source{Name: name, Timeout: 2 * time.Minute, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		client := env.Client.staying()
		hits, failed := make([][]Finding, len(list)), make([]bool, len(list))
		slots := make(chan struct{}, wmnWorkers)
		asked := 0
		var wg sync.WaitGroup
		for i, s := range list {
			if !s.accepts(seed.Value) {
				continue
			}
			asked++
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				found, page, err := s.has(ctx, client, seed.Value)
				if err == nil && found {
					// A site that also "has" a random nick answers yes to everyone.
					var fake bool
					var control []byte
					fake, control, err = s.has(ctx, client, "zq"+strings.ToLower(rand.Text()[:10]))
					if fake {
						err = errors.New("сайт підтверджує будь-який нік")
					}
					if err == nil {
						link := s.profile(seed.Value)
						hits[i] = append([]Finding{guess("account", s.Name, link)}, pageDetails(page, control, seed.Value, link)...)
						env.found(hits[i]...)
					}
				}
				failed[i] = err != nil
			})
		}
		wg.Wait()
		var out []Finding
		bad := 0
		for i := range list {
			out = append(out, hits[i]...)
			if failed[i] {
				bad++
			}
		}
		if bad > 0 {
			return out, fmt.Errorf("без надійної відповіді сайтів: %d із %d", bad, asked)
		}
		return out, nil
	}}
}
