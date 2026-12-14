package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

const slowTimeout = 30 * time.Second // crt.sh and Wayback often need more than the default

func fact(typ, value, link string) Finding {
	return Finding{typ, value, Fact, []Evidence{{URL: link}}}
}

func guess(typ, value, link string) Finding {
	return Finding{typ, value, Hypothesis, []Evidence{{URL: link}}}
}

func decode(r Response, v any) error {
	if err := r.Err(); err != nil {
		return err
	}
	if json.Unmarshal(r.Body, v) != nil {
		return errors.New("неочікуваний формат відповіді")
	}
	return nil
}

// dnsErr treats a missing record as an empty answer, not a failure.
func dnsErr(err error) error {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return nil
	}
	return err
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func DomainSources(domain string) []Source {
	return []Source{
		{Name: "DNS A/AAAA", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			ips, err := env.DNS.LookupNetIP(ctx, "ip", domain)
			var out []Finding
			for _, ip := range ips {
				out = append(out, fact("ip", ip.Unmap().String(), ""))
			}
			return out, dnsErr(err)
		}},
		mxSource(domain),
		{Name: "DNS NS", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			list, err := env.DNS.LookupNS(ctx, domain)
			var out []Finding
			for _, ns := range list {
				out = append(out, fact("ns", trimDot(ns.Host), ""))
			}
			return out, dnsErr(err)
		}},
		txtSource("DNS TXT", "txt", domain, ""),
		{Name: "RDAP", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return rdapDomain(ctx, env, domain)
		}},
		{Name: "crt.sh", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return crtsh(ctx, env, domain)
		}},
		{Name: "Wayback", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return wayback(ctx, env, domain)
		}},
	}
}

func mxSource(domain string) Source {
	return Source{Name: "DNS MX", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		list, err := env.DNS.LookupMX(ctx, domain)
		var out []Finding
		for _, mx := range list {
			if h := trimDot(mx.Host); h != "" { // "." means the domain accepts no mail
				out = append(out, fact("mx", h, ""))
			}
		}
		return out, dnsErr(err)
	}}
}

// txtSource returns TXT records of name that start with prefix.
func txtSource(name, typ, host, prefix string) Source {
	return Source{Name: name, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		list, err := env.DNS.LookupTXT(ctx, host)
		var out []Finding
		for _, txt := range list {
			if strings.HasPrefix(strings.ToLower(txt), strings.ToLower(prefix)) {
				out = append(out, fact(typ, txt, ""))
			}
		}
		return out, dnsErr(err)
	}}
}

// subdomainOf normalizes a host and reports whether it is strictly below domain.
func subdomainOf(host, domain string) (string, bool) {
	host = strings.TrimPrefix(trimDot(strings.TrimSpace(host)), "*.")
	return host, strings.HasSuffix(host, "."+domain) && domainRe.MatchString(host)
}

func crtsh(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	const base = "https://crt.sh/?q=%25."
	r, err := env.Client.Get(ctx, base+domain+"&output=json", nil)
	if err != nil {
		return nil, err
	}
	var certs []struct {
		Names string `json:"name_value"`
	}
	// crt.sh answers 404 during outages, so only "[]" means "nothing found".
	if err := decode(r, &certs); err != nil {
		return nil, err
	}
	var hosts []string
	for _, c := range certs {
		for _, n := range strings.Split(c.Names, "\n") {
			if h, ok := subdomainOf(n, domain); ok {
				hosts = append(hosts, h)
			}
		}
	}
	slices.Sort(hosts)
	var out []Finding
	for _, h := range slices.Compact(hosts) {
		out = append(out, fact("subdomain", h, base+domain))
	}
	return out, nil
}

func wayback(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://web.archive.org/cdx/search/cdx?url="+domain+
		"&matchType=domain&output=json&fl=original&collapse=urlkey&limit=1000", nil)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	if r.Status == 200 && len(bytes.TrimSpace(r.Body)) == 0 {
		return nil, nil
	}
	if err := decode(r, &rows); err != nil {
		return nil, err
	}
	var subs, pages []Finding
	seen := map[string]bool{}
	for i, row := range rows {
		if i == 0 || len(row) == 0 { // the first row is a header
			continue
		}
		link := "https://web.archive.org/web/*/" + row[0]
		if u, err := url.Parse(row[0]); err == nil {
			if h, ok := subdomainOf(u.Hostname(), domain); ok && !seen[h] {
				seen[h] = true
				subs = append(subs, fact("subdomain", h, link))
			}
		}
		pages = append(pages, fact("archived_url", row[0], link))
	}
	return append(subs, pages...), nil
}

type rdapObject struct {
	Name, Country, StartAddress, EndAddress string
	Status                                  []string
	Events                                  []struct{ EventAction, EventDate string }
	Nameservers                             []struct{ LdhName string }
	Entities                                []struct {
		Roles      []string
		VcardArray []json.RawMessage
	}
}

// entityName returns the vCard full name of the first entity with the role.
func (o rdapObject) entityName(role string) string {
	for _, e := range o.Entities {
		if !slices.Contains(e.Roles, role) || len(e.VcardArray) < 2 {
			continue
		}
		var props [][]any
		if json.Unmarshal(e.VcardArray[1], &props) != nil {
			continue
		}
		for _, p := range props {
			if len(p) >= 4 && p[0] == "fn" {
				if name, _ := p[3].(string); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

// rdapGet reports ok=false when the registry has no such object.
func rdapGet(ctx context.Context, env *Env, link string) (o rdapObject, ok bool, err error) {
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return o, false, err
	}
	if r.Status == 404 {
		if bytes.Contains(r.Body, []byte("No RDAP service")) {
			return o, false, errors.New("реєстр не підтримує RDAP")
		}
		return o, false, nil
	}
	err = decode(r, &o)
	return o, err == nil, err
}

func rdapDomain(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	// Registries know only registered domains, so drop labels until one matches.
	for d := domain; strings.Contains(d, "."); _, d, _ = strings.Cut(d, ".") {
		link := "https://rdap.org/domain/" + d
		o, ok, err := rdapGet(ctx, env, link)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var out []Finding
		add := func(typ, value string) {
			if value != "" {
				out = append(out, fact(typ, value, link))
			}
		}
		if d != domain {
			add("registered_domain", d)
		}
		add("registrar", o.entityName("registrar"))
		for _, action := range [][2]string{{"registration", "registered"}, {"expiration", "expires"}} {
			for _, e := range o.Events {
				if e.EventAction == action[0] {
					day, _, _ := strings.Cut(e.EventDate, "T")
					add(action[1], day)
				}
			}
		}
		for _, s := range o.Status {
			add("domain_status", s)
		}
		for _, ns := range o.Nameservers {
			add("ns", trimDot(ns.LdhName))
		}
		return out, nil
	}
	return nil, nil
}
