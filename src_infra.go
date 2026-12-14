package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// certSpotter is a second source of certificates: crt.sh is often down.
func certSpotter(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	link := "https://api.certspotter.com/v1/issuances?domain=" + domain + "&include_subdomains=true&expand=dns_names"
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	var certs []struct {
		Names []string `json:"dns_names"`
	}
	if err := decode(r, &certs); err != nil {
		return nil, err
	}
	var subs, related []string
	for _, c := range certs {
		for _, n := range c.Names {
			h, ok := subdomainOf(n, domain)
			switch {
			case ok:
				subs = append(subs, h)
			case h != domain && domainRe.MatchString(h):
				related = append(related, h)
			}
		}
	}
	var out []Finding
	for _, h := range sortedUnique(subs) {
		out = append(out, fact("subdomain", h, link))
	}
	for _, h := range sortedUnique(related) { // a hosting company may put strangers into one certificate
		out = append(out, guess("related_domain", h, link))
	}
	return out, nil
}

func sortedUnique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

// hackerTarget answers in plain text, errors included, always with HTTP 200.
func hackerTarget(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	link := "https://api.hackertarget.com/hostsearch/?q=" + domain
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(r.Body))
	if strings.Contains(text, "API count exceeded") {
		return nil, errors.New("вичерпано денний ліміт")
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if text == "" || strings.HasPrefix(text, "error invalid host") || strings.HasPrefix(text, "No DNS A records") {
		return nil, nil
	}
	var out []Finding
	valid := false
	for _, line := range strings.Split(text, "\n") {
		host, _, ok := strings.Cut(line, ",")
		valid = valid || ok
		if h, sub := subdomainOf(host, domain); ok && sub {
			out = append(out, fact("subdomain", h, link))
		}
	}
	if !valid {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	return out, nil
}

type scan struct {
	Task struct{ UUID, Time string }
	Page struct {
		Domain, IP, Title, Server string
		Status                    any // string or number
	}
}

func (s scan) link() string { return "https://urlscan.io/result/" + s.Task.UUID + "/" }
func (s scan) day() string  { return day(s.Task.Time) }

// urlscan searches scans that other people already made; it starts no new scan.
func urlscan(ctx context.Context, env *Env, query string) ([]scan, error) {
	r, err := env.Client.Get(ctx, "https://urlscan.io/api/v1/search/?size=100&q="+url.QueryEscape(query), nil)
	if err != nil {
		return nil, err
	}
	var body struct{ Results []scan }
	err = decode(r, &body)
	return body.Results, err
}

func urlscanDomain(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	scans, err := urlscan(ctx, env, "page.domain:"+domain)
	var out, page []Finding
	seen := map[string]bool{}
	first := func(key string) bool {
		was := seen[key]
		seen[key] = true
		return !was
	}
	for _, s := range scans { // newest first
		h, sub := subdomainOf(s.Page.Domain, domain)
		if !sub && h != domain {
			continue
		}
		if sub && first(h) {
			out = append(out, fact("subdomain", h, s.link()))
		}
		if s.Page.IP != "" && first(s.Page.IP+" "+h) {
			out = append(out, fact("seen_ip", s.Page.IP+" ("+h+", "+s.day()+")", s.link()))
		}
		if status := fmt.Sprint(s.Page.Status); h == domain && (status == "200" || status == "<nil>") && first("page") {
			if s.Page.Title != "" {
				page = append(page, fact("page_title", s.Page.Title+" ("+s.day()+")", s.link()))
			}
			if s.Page.Server != "" {
				page = append(page, fact("server", s.Page.Server+" ("+s.day()+")", s.link()))
			}
		}
	}
	return append(out, page...), err
}

func urlscanIP(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	scans, err := urlscan(ctx, env, `page.ip:"`+seed.Value+`"`)
	var out []Finding
	seen := map[string]bool{}
	for _, s := range scans {
		if s.Page.IP != seed.Value || s.Page.Domain == "" || seen[s.Page.Domain] {
			continue
		}
		seen[s.Page.Domain] = true
		out = append(out, fact("seen_site", s.Page.Domain+" ("+s.day()+")", s.link()))
	}
	return out, err
}

func ripeStat(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://stat.ripe.net/data/prefix-overview/data.json?sourceapp=nyshka&resource="+seed.Value, nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Status string
		Data   struct {
			Announced bool
			Resource  string
			ASNs      []struct {
				ASN    int
				Holder string
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Status == "error" {
		return nil, errors.New("джерело повернуло помилку")
	}
	if !body.Data.Announced {
		return nil, nil
	}
	link := "https://stat.ripe.net/" + seed.Value
	var out []Finding
	for _, a := range body.Data.ASNs {
		out = append(out, fact("asn", strings.TrimSpace(fmt.Sprintf("AS%d %s", a.ASN, a.Holder)), link))
	}
	return append(out, fact("prefix", body.Data.Resource, link)), nil
}
