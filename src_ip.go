package main

import (
	"context"
	"net/url"
	"strconv"
)

func IPSources() []Source {
	return []Source{
		{Name: "RDAP", Run: rdapIP},
		{Name: "Зворотний DNS", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
			names, err := env.DNS.LookupAddr(ctx, seed.Value)
			var out []Finding
			for _, n := range names {
				out = append(out, fact("host", trimDot(n), ""))
			}
			return out, dnsErr(err)
		}},
		{Name: "Shodan InternetDB", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
			link := "https://internetdb.shodan.io/" + seed.Value
			return shodan(ctx, env, link, link)
		}},
		{Name: "RIPEstat", Run: ripeStat},
		{Name: "urlscan.io", Run: urlscanIP},
		{Name: "ipwho.is", Run: ipWho},
		{Name: "GreyNoise", Run: greyNoise},
		{Name: "Tor", Run: torRelay},
		stopForumSpam("ip"),
		{Name: "THC", Run: thcIP},
		{Name: "Контакт для скарг", Run: abuseContact},
		{Name: "Mnemonic PDNS", Run: mnemonic},
		{Name: "Spamhaus DROP", Run: spamhausDrop},
		{Name: "Feodo Tracker", Run: feodo},
		{Name: "Списки спаму", Run: dnsbl},
		{Name: "Хмари", Run: clouds},
		{Name: "PeeringDB", Run: peeringDB},
		{Name: "RIPEstat, геолокація", Run: geoLite},
		{Name: "Shodan", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
			key := env.Getenv("NYSHKA_SHODAN_KEY")
			if key == "" {
				return nil, ErrNoKey
			}
			return shodan(ctx, env, "https://api.shodan.io/shodan/host/"+seed.Value+"?key="+url.QueryEscape(key),
				"https://www.shodan.io/host/"+seed.Value)
		}},
	}
}

// shodan reads both InternetDB and the keyed host API: they share field names.
// link is the public page for the evidence; it never contains the key.
func shodan(ctx context.Context, env *Env, api, link string) ([]Finding, error) {
	r, err := env.Client.Get(ctx, api, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if r.Status == 401 {
		return nil, errBadKey
	}
	var h struct {
		Ports                  []int
		Hostnames, Tags, Vulns []string
		Org, OS                string
	}
	if err := decode(r, &h); err != nil {
		return nil, err
	}
	var out []Finding
	for _, p := range h.Ports {
		out = append(out, fact("port", strconv.Itoa(p), link))
	}
	for _, n := range h.Hostnames {
		out = append(out, fact("host", trimDot(n), link))
	}
	for _, t := range h.Tags {
		out = append(out, fact("tag", t, link))
	}
	if h.Org != "" {
		out = append(out, fact("org", h.Org, link))
	}
	if h.OS != "" {
		out = append(out, fact("os", h.OS, link))
	}
	for _, v := range h.Vulns { // inferred from software versions, not tested
		out = append(out, guess("vuln", v, link))
	}
	return out, nil
}

func rdapIP(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://rdap.org/ip/" + seed.Value
	o, ok, err := rdapGet(ctx, env, link)
	if err != nil || !ok {
		return nil, err
	}
	out := []Finding{fact("network", o.Name+" ("+o.StartAddress+" - "+o.EndAddress+")", link)}
	if owner := o.entityName("registrant", "org"); owner != "" {
		out = append(out, fact("owner", owner, link))
	}
	if o.Country != "" {
		out = append(out, fact("country", o.Country, link))
	}
	return out, nil
}
