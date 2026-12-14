package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Free sources that need no key.

// ubuntuKeys reads names and other addresses from PGP keys. Unlike keys.openpgp.org,
// this server does not verify the address, so everything here is a guess.
func ubuntuKeys(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://keyserver.ubuntu.com/pks/lookup?op=index&search=" + url.QueryEscape(seed.Value)
	r, err := env.Client.Get(ctx, link+"&options=mr", nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(r.Body), "info:") {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	var out []Finding
	for _, key := range strings.Split(string(r.Body), "\npub:")[1:] {
		var found []Finding
		same := false
		for _, line := range strings.Split(key, "\n") {
			rest, ok := strings.CutPrefix(line, "uid:")
			if !ok {
				continue
			}
			uid, _, _ := strings.Cut(rest, ":")
			if s, err := url.PathUnescape(uid); err == nil {
				uid = s
			}
			name, _, _ := strings.Cut(uid, "<")
			name, _, _ = strings.Cut(name, "(") // a comment
			if name = strings.TrimSpace(plainText(name)); name != "" && !strings.Contains(name, "@") {
				found = append(found, guess("name", name, link))
			}
			for _, e := range findEmails(uid) {
				if strings.EqualFold(e, seed.Value) {
					same = true
				} else {
					found = append(found, guess("email", e, link))
				}
			}
		}
		if same { // the search is loose
			out = append(out, found...)
		}
	}
	return onePerValue(out), nil
}

// xposedOrNot names the breaches an address was seen in, never their content.
func xposedOrNot(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.xposedornot.com/v1/check-email/"+url.PathEscape(seed.Value), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var body struct {
		Error    string
		Breaches [][]string
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Breaches == nil && body.Error != "Not found" {
		return nil, errors.New("джерело повернуло помилку")
	}
	var out []Finding
	for _, name := range slices.Concat(body.Breaches...) {
		out = append(out, guess("breach", name, "https://xposedornot.com/breach/"+url.PathEscape(name)))
	}
	return out, nil
}

func launchpad(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.launchpad.net/1.0/people?ws.op=findPerson&text="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Entries []struct {
			Name, Display_name, Web_link string
			Is_team                      bool
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, p := range body.Entries {
		if p.Is_team {
			continue
		}
		out = append(out, guess("account", "Launchpad", p.Web_link), guess("nick", p.Name, p.Web_link))
		if p.Display_name != "" {
			out = append(out, guess("name", p.Display_name, p.Web_link))
		}
	}
	return out, nil
}

// npm shows the addresses of package maintainers.
func npm(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://registry.npmjs.org/-/v1/search?size=50&text="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Objects []struct {
			Package struct {
				Name        string
				Maintainers []struct{ Email, Username string }
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, o := range body.Objects {
		for _, m := range o.Package.Maintainers {
			if strings.EqualFold(m.Email, seed.Value) && m.Username != "" { // the search is loose
				out = append(out, guess("nick", m.Username, "https://www.npmjs.com/package/"+o.Package.Name))
			}
		}
	}
	return onePerValue(out), nil
}

// stopForumSpam works for emails and IPs: field is the name of both the parameter and the answer.
func stopForumSpam(field string) Source {
	return Source{Name: "StopForumSpam", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		r, err := env.Client.Get(ctx, "https://api.stopforumspam.org/api?json&"+field+"="+url.QueryEscape(seed.Value), nil)
		if err != nil {
			return nil, err
		}
		type entry struct {
			Frequency int
			LastSeen  string
		}
		var body struct {
			Success   int
			Email, IP entry
		}
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		if body.Success != 1 {
			return nil, errors.New("джерело повернуло помилку")
		}
		e := body.Email
		if field == "ip" {
			e = body.IP
		}
		if e.Frequency == 0 {
			return nil, nil
		}
		return []Finding{guess("spam", fmt.Sprintf("скарг: %d, остання %s", e.Frequency, day(e.LastSeen)), "https://www.stopforumspam.com/")}, nil
	}}
}

func ipWho(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://ipwho.is/" + seed.Value
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Success                        bool
		Message, Country, Region, City string
		Connection                     struct{ ISP string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.Success {
		if strings.Contains(strings.ToLower(body.Message), "reserved") {
			return nil, nil
		}
		return nil, errors.New("джерело повернуло помилку")
	}
	var place []string
	for _, p := range []string{body.City, body.Region, body.Country} {
		if p != "" && !slices.Contains(place, p) {
			place = append(place, p)
		}
	}
	var out []Finding
	if len(place) > 0 { // where the provider is, not where the person is
		out = append(out, guess("location", strings.Join(place, ", "), link))
	}
	if body.Connection.ISP != "" {
		out = append(out, guess("org", body.Connection.ISP, link))
	}
	return out, nil
}

func greyNoise(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.greynoise.io/v3/community/"+seed.Value, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var body struct {
		Noise, Riot          bool
		Classification, Name string
		LastSeen             string `json:"last_seen"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	link, seen := "https://viz.greynoise.io/ip/"+seed.Value, ""
	if body.LastSeen != "" {
		seen = " (" + body.LastSeen + ")"
	}
	var out []Finding
	if body.Noise {
		out = append(out, fact("tag", "сканує інтернет, "+body.Classification+seen, link))
	}
	if body.Riot {
		out = append(out, fact("tag", "відомий сервіс: "+body.Name+seen, link))
	}
	return out, nil
}

func torRelay(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://onionoo.torproject.org/details?fields=nickname,or_addresses,exit_addresses,flags&search="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Relays []struct {
			Nickname string
			Or       []string `json:"or_addresses"`
			Exit     []string `json:"exit_addresses"`
			Flags    []string
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, relay := range body.Relays {
		here := slices.Contains(relay.Exit, seed.Value)
		for _, a := range relay.Or {
			p, err := netip.ParseAddrPort(a)
			here = here || err == nil && p.Addr().String() == seed.Value
		}
		if !here { // the search matches prefixes
			continue
		}
		value := "вузол Tor " + relay.Nickname
		if slices.Contains(relay.Flags, "Exit") {
			value += ", вихідний"
		}
		out = append(out, fact("tag", value, "https://metrics.torproject.org/rs.html#search/"+seed.Value))
	}
	return out, nil
}

// subdomainCenter collects names from many places and does not say whether they still exist.
func subdomainCenter(domain string) Source {
	return Source{Name: "Subdomain Center", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		link := "https://api.subdomain.center/?domain=" + domain
		r, err := env.Client.Get(ctx, link, nil)
		if err != nil {
			return nil, err
		}
		var names, hosts []string
		if err := decode(r, &names); err != nil {
			return nil, err
		}
		for _, n := range names {
			if h, ok := subdomainOf(n, domain); ok {
				hosts = append(hosts, h)
			}
		}
		var out []Finding
		for _, h := range sortedUnique(hosts) {
			out = append(out, guess("subdomain", h, link))
		}
		return out, nil
	}}
}
