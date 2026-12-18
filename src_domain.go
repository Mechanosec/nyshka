package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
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

// rooted keeps the resolver from retrying the name under the local search domain.
func rooted(name string) string { return name + "." }

func DomainSources(domain string) []Source {
	out := []Source{
		{Name: "DNS A/AAAA", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			ips, err := env.DNS.LookupNetIP(ctx, "ip", rooted(domain))
			var out []Finding
			for _, ip := range ips {
				out = append(out, fact("ip", ip.Unmap().String(), ""))
			}
			return out, dnsErr(err)
		}},
		mxSource(domain),
		{Name: "DNS NS", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			list, err := env.DNS.LookupNS(ctx, rooted(domain))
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
		{Name: "Wayback", Timeout: archiveTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return wayback(ctx, env, domain)
		}},
		txtSource("DMARC", "dmarc", "_dmarc."+domain, "v=DMARC1"),
		{Name: "Власник у сертифікаті", Run: certOwner},
		{Name: "Cert Spotter", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return certSpotter(ctx, env, domain)
		}},
		{Name: "HackerTarget", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return hackerTarget(ctx, env, domain)
		}},
		{Name: "urlscan.io", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
			return urlscanDomain(ctx, env, domain)
		}},
		subdomainCenter(domain),
		{Name: "THC", Run: thcDomain},
		{Name: "Сервіси за DNS", Run: dnsServices},
		{Name: "DNS SOA і CAA", Run: soaAndCAA},
		{Name: "Microsoft 365", Run: microsoft365},
		{Name: "Wikidata", Run: wikidata},
		{Name: "OpenStreetMap", Timeout: 60 * time.Second, Run: openStreetMap},
		{Name: "HackerTarget, аналітика", Run: analytics},
		{Name: "HackerTarget, спільні DNS", Run: sharedDNS},
		{Name: "Mnemonic PDNS", Run: mnemonic},
		{Name: "HIBP, витоки сайту", Run: hibpDomain},
		{Name: "Bluesky (домен)", Run: blueskyDomain},
		rapidDNS(domain),
		arquivo(domain),
		{Name: "Intelligence X", Run: intelx},
		{Name: "Архів сайту", Timeout: archiveTimeout, Run: siteArchive},
	}
	if strings.HasSuffix(domain, ".ua") {
		out = append(out, Source{Name: "WHOIS .ua", Run: whoisUA})
	}
	return out
}

func mxSource(domain string) Source {
	return Source{Name: "DNS MX", Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		list, err := env.DNS.LookupMX(ctx, rooted(domain))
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
		list, err := env.DNS.LookupTXT(ctx, rooted(host))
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
	Links                                   []struct{ Rel, Href string }
	Entities                                []struct {
		Roles      []string
		VcardArray []json.RawMessage
	}
}

// entityName returns the vCard full name of the first entity with the role
// and, if kind is set, with that vCard kind.
func (o rdapObject) entityName(role, kind string) string {
	for _, e := range o.Entities {
		if !slices.Contains(e.Roles, role) || len(e.VcardArray) < 2 {
			continue
		}
		var props [][]any
		if json.Unmarshal(e.VcardArray[1], &props) != nil {
			continue
		}
		card := map[any]string{}
		for _, p := range props {
			if len(p) >= 4 {
				card[p[0]], _ = p[3].(string)
			}
		}
		if card["fn"] != "" && (kind == "" || card["kind"] == kind) {
			return card["fn"]
		}
	}
	return ""
}

// hiddenRe matches the placeholders of privacy services and registries.
var hiddenRe = regexp.MustCompile(`(?i)^\s*$|redact|privacy|not published|not disclosed|withheld|protected|gdpr|masked|whoisguard|by proxy|on behalf`)

// card returns the vCard fields of the first entity with the role; the address is joined into one line.
func (o rdapObject) card(role string) map[string]string {
	out := map[string]string{}
	for _, e := range o.Entities {
		if !slices.Contains(e.Roles, role) || len(e.VcardArray) < 2 {
			continue
		}
		var props [][]any
		if json.Unmarshal(e.VcardArray[1], &props) != nil {
			continue
		}
		for _, p := range props {
			if len(p) < 4 {
				continue
			}
			name, _ := p[0].(string)
			switch v := p[3].(type) {
			case string:
				if out[name] == "" {
					out[name] = v
				}
			case []any:
				var parts []string
				for _, x := range v {
					if s, _ := x.(string); strings.TrimSpace(s) != "" && !hiddenRe.MatchString(s) {
						parts = append(parts, strings.TrimSpace(s))
					}
				}
				out[name] = strings.Join(parts, ", ")
			}
		}
		return out
	}
	return out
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

// Second-level labels under which registries sell names, e.g. com.ua or co.uk.
// ponytail: short list instead of the full Public Suffix List; a suffix missing here
// shows its own registration data. Use golang.org/x/net/publicsuffix if that happens.
var (
	genericSuffixes = strings.Fields("ac asn biz co com edu firm gen go gob gouv gov govt id in inc ind info ltd me mil mod muni ne net nhs nic nom or org plc police pp sch web")
	uaSuffixes      = strings.Fields(`cherkassy cherkasy chernigov chernihiv chernivtsi chernovtsy ck cn cr crimea cv
		dn dnepropetrovsk dnipropetrovsk donetsk dp if ivano-frankivsk kh kharkiv kharkov kherson khmelnitskiy
		khmelnytskyi kiev kirovograd km kr ks kv kyiv lg lt lugansk luhansk lutsk lv lviv mk mykolaiv nikolaev od
		odesa odessa pl poltava rivne rovno rv sb sebastopol sevastopol sm sumy te ternopil uz uzhgorod uzhhorod
		vinnica vinnytsia vn volyn yalta zakarpattia zaporizhzhe zaporizhzhia zhitomir zhytomyr zp zt`)
)

func publicSuffix(d string) bool {
	name, tld, _ := strings.Cut(d, ".")
	return len(tld) == 2 && slices.Contains(genericSuffixes, name) || tld == "ua" && slices.Contains(uaSuffixes, name)
}

func rdapDomain(ctx context.Context, env *Env, domain string) ([]Finding, error) {
	// Registries know only registered domains, so drop labels until one matches.
	for d := domain; strings.Contains(d, "."); _, d, _ = strings.Cut(d, ".") {
		if d != domain && publicSuffix(d) {
			break
		}
		link := "https://rdap.org/domain/" + d
		o, ok, err := rdapGet(ctx, env, link)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var out []Finding
		add := func(typ, value, link string) {
			if value != "" {
				out = append(out, fact(typ, value, link))
			}
		}
		if d != domain {
			add("registered_domain", d, link)
		}
		add("registrar", o.entityName("registrar", ""), link)
		c, owner := o.card("registrant"), link
		if hiddenRe.MatchString(cmp.Or(c["org"], c["fn"])) { // .com and .org registries keep a thin record
			for _, l := range o.Links {
				if l.Rel == "related" && publicURL(ctx, env, l.Href) {
					if r, ok, _ := rdapGet(ctx, env, l.Href); ok {
						c, owner = r.card("registrant"), l.Href
					}
					break
				}
			}
		}
		if !hiddenRe.MatchString(cmp.Or(c["org"], c["fn"])) {
			add("site_owner", cmp.Or(c["org"], c["fn"]), owner)
			add("address", c["adr"], owner)
			if e := strings.ToLower(c["email"]); realEmail(e) && !hiddenRe.MatchString(e) {
				add("email", e, owner)
			}
		}
		for _, action := range [][2]string{{"registration", "registered"}, {"expiration", "expires"}} {
			for _, e := range o.Events {
				if e.EventAction == action[0] {
					day, _, _ := strings.Cut(e.EventDate, "T")
					add(action[1], day, link)
				}
			}
		}
		for _, s := range o.Status {
			add("domain_status", s, link)
		}
		for _, ns := range o.Nameservers {
			add("ns", trimDot(ns.LdhName), link)
		}
		return out, nil
	}
	return nil, nil
}

// publicURL tells whether a link read from another server's answer leads to the public internet:
// a forged answer must not make nyshka ask a router, a cloud metadata service or the user's own machine.
// ponytail: checks the name once, so DNS rebinding between this and the request is not covered;
// a dialer that checks the address it connects to would close that.
func publicURL(ctx context.Context, env *Env, link string) bool {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || !strings.Contains(u.Hostname(), ".") {
		return false
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return false // registrars publish names, not addresses
	}
	ips, err := env.DNS.LookupNetIP(ctx, "ip", rooted(u.Hostname()))
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if ip = ip.Unmap(); !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}
