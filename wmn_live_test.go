//go:build live

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// TestUpdateWMN rebuilds wmn.json from a fresh wmn-data.json of the WhatsMyName project.
// It keeps the sites that find a real nick and do not find a made-up one.
// Run: WMN=/path/wmn-data.json go test -tags live -run TestUpdateWMN -v .
func TestUpdateWMN(t *testing.T) {
	path := os.Getenv("WMN")
	if path == "" {
		t.Skip("WMN is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		License []string  `json:"license"`
		Changes string    `json:"changes"`
		Sites   []wmnSite `json:"sites"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	host := func(link string) string {
		u, _ := url.Parse(strings.ReplaceAll(strings.ReplaceAll(link, "{account}", "x"), "{}", "x"))
		return strings.TrimPrefix(u.Hostname(), "www.")
	}
	ours := map[string]bool{}
	for _, s := range sites {
		ours[host(s.Profile)], ours[host(s.Check)] = true, true
	}
	client := NewClient().staying()
	keep := make([]bool, len(file.Sites))
	allowed := 0
	slots := make(chan struct{}, wmnWorkers)
	var wg sync.WaitGroup
	for i, s := range file.Sites {
		if !s.allowed() || ours[host(s.Check)] || ours[host(s.profile("x"))] || len(s.Known) == 0 {
			continue
		}
		allowed++
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			absent, _, err := s.has(context.Background(), client, "zqxjv83kd0qwe")
			if absent || err != nil {
				return
			}
			for _, nick := range s.Known {
				if found, _, err := s.has(context.Background(), client, nick); err == nil && found {
					keep[i] = true
					return
				}
			}
		})
	}
	wg.Wait()
	var good []wmnSite
	asked := map[string]bool{}
	for i, s := range file.Sites {
		if keep[i] && !asked[s.Check] { // some rules differ only in wording
			asked[s.Check] = true
			good = append(good, s)
		}
	}
	t.Logf("%d sites, %d allowed, %d work", len(file.Sites), allowed, len(good))
	file.Sites, file.Changes = good, "nyshka keeps only the sites that passed its filter and live check"
	out, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("wmn.json", out, 0o644); err != nil {
		t.Fatal(err)
	}
}
