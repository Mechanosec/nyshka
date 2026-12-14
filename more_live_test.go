//go:build live

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The upstream lists do not tag these.
var sensitiveSites = map[string]string{
	"porno.nl": "xx NSFW xx", "Aryion": "xx NSFW xx", "E621": "xx NSFW xx", "Erome": "xx NSFW xx", "Redtube": "xx NSFW xx", "TnAFlix": "xx NSFW xx",
	"LushStories": "xx NSFW xx", "APClips": "xx NSFW xx", "All Things Worn": "xx NSFW xx", "tubefree.org": "xx NSFW xx", "Sexuria": "xx NSFW xx", "incels.wiki": "dating", "BioHacking": "health",
	"trump.wiki": "political", "tankie.tube": "political", "pirati.ca": "political", "kolektiva.media": "political",
	"pagan.plus": "religion", "theyeshivaworld.com": "religion", "Bible.com": "religion",
}

type maigretSite struct {
	URL, URLProbe, CheckType, Engine, RegexCheck string
	PresenseStrs, AbsenceStrs, Tags, Protection  []string
	UsernameClaimed                              string
	AlexaRank                                    int
	Disabled                                     bool
	Headers                                      map[string]string
	RequestMethod                                string
}

// TestUpdateMore builds more.json from the lists of Maigret and Sherlock. It does not trust
// their rules: the difference between a real and two made-up nicks is measured here.
// Run: MAIGRET=/path/data.json SHERLOCK=/path/data.json go test -tags live -run TestUpdateMore -v -timeout 30m .
func TestUpdateMore(t *testing.T) {
	if os.Getenv("MAIGRET") == "" || os.Getenv("SHERLOCK") == "" {
		t.Skip("MAIGRET and SHERLOCK are not set")
	}
	load := func(name string, v any) {
		raw, err := os.ReadFile(os.Getenv(name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatal(err)
		}
	}
	host := func(link string) string {
		u, err := url.Parse(strings.NewReplacer("{account}", "x", "{}", "x").Replace(link))
		if err != nil {
			return ""
		}
		return strings.TrimPrefix(u.Hostname(), "www.")
	}
	taken := map[string]bool{}
	for _, s := range sites {
		taken[host(s.Profile)], taken[host(s.Check)] = true, true
	}
	for _, s := range slices.Concat(wmnSites, wmnSensitive) {
		taken[s.Check], taken[host(s.Check)], taken[host(s.profile("x"))] = true, true, true
	}
	type candidate struct {
		site            wmnSite
		present, absent []string
	}
	var list []candidate
	add := func(c candidate) {
		s := c.site
		if cat := sensitiveSites[s.Name]; cat != "" {
			s.Category, c.site.Category = cat, cat
		}
		if s.Name == "OpenAlex" || s.Name == "DataCite" { // not people
			return
		}
		if h := host(s.profile("x")); h == "" || taken[h] || taken[s.Check] || !strings.Contains(s.Check, "{account}") || !s.allowed() || len(s.Known[0]) < 2 {
			return
		} else {
			taken[h] = true
		}
		if _, err := regexp.Compile(s.Nick); err == nil {
			list = append(list, c)
		}
	}
	var maigret struct{ Sites map[string]maigretSite }
	load("MAIGRET", &maigret)
	names := make([]string, 0, len(maigret.Sites))
	for n := range maigret.Sites {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int { return maigret.Sites[a].AlexaRank - maigret.Sites[b].AlexaRank })
	for _, n := range names {
		m := maigret.Sites[n]
		if m.Disabled || m.Engine != "" || m.AlexaRank == 0 || m.AlexaRank > 1_000_000 || len(m.Headers) > 0 || len(m.Protection) > 0 || m.RequestMethod != "" && m.RequestMethod != "GET" {
			continue
		}
		s := wmnSite{Name: n, Check: strings.ReplaceAll(m.URL, "{username}", "{account}"), Nick: m.RegexCheck, Known: []string{m.UsernameClaimed}, Category: "misc", Found: "{account}"}
		if m.URLProbe != "" {
			s.Pretty, s.Check = s.Check, strings.ReplaceAll(m.URLProbe, "{username}", "{account}")
		}
		for tag, cat := range map[string]string{"porn": "xx NSFW xx", "erotic": "xx NSFW xx", "dating": "dating", "medicine": "health", "politics": "political"} {
			if slices.Contains(m.Tags, tag) {
				s.Category = cat
			}
		}
		add(candidate{s, m.PresenseStrs, m.AbsenceStrs})
	}
	var sherlock map[string]json.RawMessage
	load("SHERLOCK", &sherlock)
	for n, raw := range sherlock {
		var s struct {
			URL, URLProbe, RegexCheck string
			Claimed                   string `json:"username_claimed"`
			Method                    string `json:"request_method"`
			Headers                   map[string]string
			NSFW                      bool `json:"isNSFW"`
		}
		if json.Unmarshal(raw, &s) != nil || s.URL == "" || s.Claimed == "" || len(s.Headers) > 0 || s.Method != "" && s.Method != "GET" {
			continue
		}
		w := wmnSite{Name: n, Check: strings.ReplaceAll(s.URL, "{}", "{account}"), Nick: s.RegexCheck, Known: []string{s.Claimed}, Category: "misc", Found: "{account}"}
		if s.URLProbe != "" {
			w.Pretty, w.Check = w.Check, strings.ReplaceAll(s.URLProbe, "{}", "{account}")
		}
		if s.NSFW {
			w.Category = "xx NSFW xx"
		}
		add(candidate{w, nil, nil})
	}
	client := NewClient().staying()
	get := func(s wmnSite, nick string) (Response, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
		defer cancel()
		r, err := client.Get(ctx, strings.ReplaceAll(s.Check, "{account}", url.PathEscape(nick)), nil)
		return r, err == nil
	}
	good := make([]*wmnSite, len(list))
	slots := make(chan struct{}, 50)
	var wg sync.WaitGroup
	for i, c := range list {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			s := c.site
			real, ok := get(s, s.Known[0])
			if !ok || real.Status != 200 || !bytes.Contains(bytes.ToLower(real.Body), []byte(strings.ToLower(s.Known[0]))) {
				return // a page that does not even show the nick proves nothing
			}
			fake, ok := get(s, "zqxjv83kd0")
			if !ok || fake.Status != 200 && fake.Status != 404 && fake.Status != 410 && fake.Status/100 != 3 {
				return
			}
			s.FoundCode, s.Found, s.AbsentCode = 200, "{account}", fake.Status
			if fake.Status == 200 {
				for _, text := range c.absent {
					if text != "" && bytes.Contains(fake.Body, []byte(text)) && !bytes.Contains(real.Body, []byte(text)) {
						s.Absent = text
					}
				}
				for _, text := range c.present {
					if text != "" && bytes.Contains(real.Body, []byte(text)) && !bytes.Contains(fake.Body, []byte(text)) {
						s.Found = text
					}
				}
				if s.Absent == "" || s.Found == "{account}" {
					return // same status: demand a difference on both sides
				}
			}
			for nick, want := range map[string]bool{s.Known[0]: true, "kvjzq73xw9": false} {
				if got, _, err := s.has(context.Background(), client, nick); err != nil || got != want {
					return
				}
			}
			good[i] = &s
		})
	}
	wg.Wait()
	var out struct {
		Source string    `json:"source"`
		Sites  []wmnSite `json:"sites"`
	}
	out.Source = "Addresses from Maigret (MIT, (c) Soxoj) and Sherlock (MIT, (c) Sherlock Project); rules measured by nyshka"
	for _, s := range good {
		if s != nil {
			out.Sites = append(out.Sites, *s)
		}
	}
	t.Logf("%d candidates, %d work", len(list), len(out.Sites))
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("more.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
}
