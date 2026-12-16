package main

// Sources from docs/data-sources-research.md: open registries, lists and APIs that need no key.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// listCache keeps big public lists for a day: blocklists and cloud ranges change slowly.
type listCache struct {
	mu  sync.Mutex
	got map[string]cachedList
}

type cachedList struct {
	at time.Time
	r  Response
}

func (c *Client) GetList(ctx context.Context, link string) (Response, error) {
	if c.lists == nil {
		return c.Get(ctx, link, nil)
	}
	c.lists.mu.Lock()
	hit, ok := c.lists.got[link]
	c.lists.mu.Unlock()
	if ok && time.Since(hit.at) < 24*time.Hour {
		return hit.r, nil
	}
	r, err := c.Get(ctx, link, nil)
	if err == nil && r.Status == 200 {
		c.lists.mu.Lock()
		c.lists.got[link] = cachedList{time.Now(), r}
		c.lists.mu.Unlock()
	}
	return r, err
}

// ---- domain ----

// whoisDial asks a WHOIS server; a variable so that tests need no network.
var whoisDial = func(ctx context.Context, server, query string) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server+":43")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(conn, 1<<20))
}

// whoisUA reads the Ukrainian registry: RDAP knows nothing of .gov.ua, and WHOIS gives the owner's code.
func whoisUA(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	for d := seed.Value; strings.Contains(d, "."); _, d, _ = strings.Cut(d, ".") {
		if d != seed.Value && publicSuffix(d) {
			break
		}
		body, err := whoisDial(ctx, "whois.ua", d)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(body, []byte("No entries found")) {
			continue
		}
		out := parseWhoisUA(string(body))
		if len(out) == 0 && !bytes.Contains(body, []byte("domain:")) {
			return nil, errors.New("неочікуваний формат відповіді")
		}
		var owner string
		for _, f := range out {
			switch {
			case f.Type == "company_code":
				lei, err := gleif(ctx, env, "entity.registeredAs", f.Value, true)
				return append(out, lei...), err
			case f.Type == "site_owner" && owner == "":
				owner = f.Value
			}
		}
		if owner != "" {
			lei, err := gleif(ctx, env, "fulltext", owner, false)
			return append(out, lei...), err
		}
		return out, nil
	}
	return nil, nil
}

func parseWhoisUA(text string) (out []Finding) {
	section := "domain"
	blocks := map[string]map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if h, ok := strings.CutPrefix(line, "% "); ok && strings.HasSuffix(h, ":") {
			section = strings.TrimSuffix(h, ":")
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if v = strings.TrimSpace(v); !ok || v == "" || strings.HasPrefix(line, "%") {
			continue
		}
		if blocks[section] == nil {
			blocks[section] = map[string][]string{}
		}
		blocks[section][k] = append(blocks[section][k], v)
	}
	add := func(typ, value string) {
		if value != "" {
			out = append(out, fact(typ, value, ""))
		}
	}
	domain := blocks["domain"]
	for _, d := range [][2]string{{"created", "registered"}, {"expires", "expires"}} {
		if v := domain[d[0]]; len(v) > 0 {
			add(d[1], strings.Fields(v[0])[0])
		}
	}
	if r := blocks["Registrar"]["organization"]; len(r) > 0 {
		add("registrar", r[0])
	}
	owner := blocks["Registrant"]
	if owner == nil && domain["remark"] != nil { // a state body: its contact is the institution
		owner = blocks["Administrative Contacts"]
	}
	if len(owner["organization"]) == 0 || hiddenRe.MatchString(owner["organization"][0]) {
		return out
	}
	for _, o := range owner["organization"] {
		add("site_owner", o)
	}
	add("address", strings.Join(owner["address"][:min(2, len(owner["address"]))], ", "))
	for _, e := range owner["e-mail"] {
		if realEmail(e) {
			add("email", strings.ToLower(e))
		}
	}
	for _, p := range owner["phone"] {
		add("phone", strings.ReplaceAll(p, ".", ""))
	}
	for _, c := range owner["org-id"] {
		if len(c) == 8 && strings.Trim(c, "0123456789") == "" {
			add("company_code", c)
		}
	}
	return out
}

// gleif finds the global legal entity ID. A match by code is sure, a match by name is not.
func gleif(ctx context.Context, env *Env, filter, value string, sure bool) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.gleif.org/api/v1/lei-records?page%5Bsize%5D=3&filter%5B"+filter+"%5D="+url.QueryEscape(value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Data []struct {
			Attributes struct {
				LEI    string
				Entity struct{ LegalName struct{ Name string } }
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	add := guess
	if sure {
		add = fact
	}
	var out []Finding
	for _, d := range body.Data {
		link := "https://search.gleif.org/#/record/" + d.Attributes.LEI
		out = append(out, add("lei", d.Attributes.LEI, link), add("org", d.Attributes.Entity.LegalName.Name, link))
	}
	return out, nil
}

// htGet reads a HackerTarget answer; "" means nothing found.
func htGet(ctx context.Context, env *Env, link string) (string, error) {
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(r.Body))
	if strings.Contains(text, "API count exceeded") {
		return "", errors.New("вичерпано денний ліміт")
	}
	if err := r.Err(); err != nil {
		return "", err
	}
	if lower := strings.ToLower(text); strings.HasPrefix(lower, "error") || strings.HasPrefix(lower, "no ") {
		return "", nil
	}
	return text, nil
}

// analytics finds tracking IDs on the site and other sites with the same ID.
func analytics(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://api.hackertarget.com/analyticslookup/?q=" + seed.Value
	text, err := htGet(ctx, env, link)
	var ids []string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) == 3 && !slices.Contains(ids, f[2]) {
			ids = append(ids, f[2])
		}
	}
	var out []Finding
	for _, id := range ids {
		out = append(out, fact("analytics_id", id, link))
	}
	for _, id := range ids[:min(2, len(ids))] { // each ID costs a request of a shared daily limit
		other := "https://api.hackertarget.com/analyticslookup/?q=" + id
		text, err := htGet(ctx, env, other)
		if err != nil {
			return out, err
		}
		for _, line := range strings.Split(text, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] == seed.Value || strings.HasSuffix(f[0], "."+seed.Value) {
				continue
			}
			out = append(out, guess("related_domain", f[0]+" ("+id+")", other))
		}
	}
	return out, err
}

// brandLabel is the name a company registers, e.g. "kyivstar" in www.kyivstar.com.ua.
func brandLabel(domain string) string {
	labels := strings.Split(domain, ".")
	for i := range labels[:len(labels)-1] {
		if rest := strings.Join(labels[i+1:], "."); !strings.Contains(rest, ".") || publicSuffix(rest) {
			return labels[i]
		}
	}
	return ""
}

// sharedDNS lists sites on the company's own name servers; a hoster's servers would list strangers.
func sharedDNS(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	list, err := env.DNS.LookupNS(ctx, rooted(seed.Value))
	if err = dnsErr(err); err != nil {
		return nil, err
	}
	brand := brandLabel(seed.Value)
	var out []Finding
	for _, ns := range list {
		host := trimDot(ns.Host)
		if len(brand) < 4 || !strings.Contains(host, brand) {
			continue
		}
		link := "https://api.hackertarget.com/findshareddns/?q=" + host
		text, err := htGet(ctx, env, link)
		if err != nil {
			return out, err
		}
		for _, d := range strings.Fields(text) {
			if d != seed.Value && !strings.HasSuffix(d, "."+seed.Value) && len(out) < 50 {
				out = append(out, guess("related_domain", d+" ("+host+")", link))
			}
		}
		break // the other servers of the company list the same
	}
	return out, nil
}

// mnemonic is passive DNS: what the name pointed to, or which names pointed to the IP, and when.
func mnemonic(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://api.mnemonic.no/pdns/v3/" + seed.Value + "?limit=50"
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var body struct {
		Count int
		Data  []struct {
			Query, Answer, RRType                 string
			FirstSeenTimestamp, LastSeenTimestamp int64
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if seed.Kind == KindIP && body.Count > 200 {
		return nil, emptyNote(fmt.Sprintf("адреса спільна для %d доменів (CDN або хостинг), список пропущено", body.Count))
	}
	var out []Finding
	for _, d := range body.Data {
		other := d.Answer
		if seed.Kind == KindIP {
			other = d.Query
		}
		when := day(strconv.FormatInt(d.FirstSeenTimestamp, 10)) + " – " + day(strconv.FormatInt(d.LastSeenTimestamp, 10))
		out = append(out, fact("dns_history", strings.ToUpper(d.RRType)+" "+trimDot(other)+" ("+when+")", link))
	}
	return out, nil
}

// hibpDomain tells whether the site itself leaked its users' data. The catalog needs no key.
func hibpDomain(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://haveibeenpwned.com/api/v3/breaches?domain="+url.QueryEscape(seed.Value), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var list []struct {
		Name, Title, BreachDate  string
		PwnCount                 int
		DataClasses              []string
		IsVerified, IsFabricated bool
	}
	if err := decode(r, &list); err != nil {
		return nil, err
	}
	var out []Finding
	for _, b := range list {
		add, link := fact, "https://haveibeenpwned.com/Breach/"+url.PathEscape(b.Name)
		if !b.IsVerified || b.IsFabricated {
			add = guess
		}
		out = append(out, add("breach", fmt.Sprintf("%s (%s, записів: %d)", b.Title, b.BreachDate, b.PwnCount), link))
		if len(b.DataClasses) > 0 {
			out = append(out, add("leaked", b.Title+": "+strings.Join(b.DataClasses, ", "), link))
		}
	}
	return out, nil
}

// blueskyDomain: a domain used as a Bluesky name is proven by its owner through DNS or the site.
func blueskyDomain(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	api := "https://public.api.bsky.app/xrpc/"
	r, err := env.Client.Get(ctx, api+"com.atproto.identity.resolveHandle?handle="+url.QueryEscape(seed.Value), nil)
	if err != nil || r.Status == 400 && bytes.Contains(r.Body, []byte("Unable to resolve")) {
		return nil, err
	}
	var h struct{ DID string }
	if err := decode(r, &h); err != nil {
		return nil, err
	}
	link := "https://bsky.app/profile/" + seed.Value
	out := []Finding{fact("account", "Bluesky", link)}
	r, err = env.Client.Get(ctx, api+"app.bsky.actor.getProfile?actor="+url.QueryEscape(h.DID), nil)
	if err != nil {
		return out, err
	}
	var p struct{ DisplayName, Description string }
	if err := decode(r, &p); err != nil {
		return out, err
	}
	for _, x := range [][2]string{{"name", p.DisplayName}, {"bio", p.Description}} {
		if x[1] != "" {
			out = append(out, fact(x[0], x[1], link))
		}
	}
	return out, nil
}

var tdRe = regexp.MustCompile(`<td>([a-z0-9._-]+)</td>`)

func rapidDNS(domain string) Source {
	return Source{Name: "RapidDNS", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		link := "https://rapiddns.io/subdomain/" + domain + "?full=1"
		r, err := env.Client.Get(ctx, link, nil)
		if err != nil {
			return nil, err
		}
		if err := r.Err(); err != nil {
			return nil, err
		}
		if !bytes.Contains(r.Body, []byte("subdomains")) {
			return nil, errLayout
		}
		var hosts []string
		for _, m := range tdRe.FindAllSubmatch(r.Body, -1) {
			if h, ok := subdomainOf(string(m[1]), domain); ok {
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

// arquivo is the Portuguese web archive; it keeps other zones too and answers when Wayback does not.
func arquivo(domain string) Source {
	return Source{Name: "Arquivo.pt", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		r, err := env.Client.Get(ctx, "https://arquivo.pt/wayback/cdx?matchType=domain&output=json&limit=500&fl=url,timestamp&url="+domain, nil)
		if err != nil {
			return nil, err
		}
		if err := r.Err(); err != nil {
			return nil, err
		}
		var subs, pages []Finding
		seen := map[string]bool{}
		for _, line := range bytes.Split(r.Body, []byte("\n")) {
			var row struct{ URL, Timestamp string }
			if json.Unmarshal(line, &row) != nil || seen[row.URL] || webURL(row.URL) == "" {
				continue
			}
			seen[row.URL] = true
			link := "https://arquivo.pt/wayback/" + row.Timestamp + "/" + row.URL
			if u, err := url.Parse(row.URL); err == nil {
				if h, ok := subdomainOf(u.Hostname(), domain); ok && h != "www."+domain && !seen[h] {
					seen[h] = true
					subs = append(subs, fact("subdomain", h, link))
				}
			}
			if len(pages) < 100 {
				pages = append(pages, fact("archived_url", row.URL, link))
			}
		}
		return append(subs, pages...), nil
	}}
}

// ---- IP ----

func spamhausDrop(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	ip, _ := netip.ParseAddr(seed.Value)
	link := "https://www.spamhaus.org/drop/drop_v4.json"
	if ip.Is6() {
		link = "https://www.spamhaus.org/drop/drop_v6.json"
	}
	r, err := env.Client.GetList(ctx, link)
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	for _, line := range bytes.Split(r.Body, []byte("\n")) {
		var row struct{ CIDR, SBLID string }
		if json.Unmarshal(line, &row) != nil {
			continue
		}
		if p, err := netip.ParsePrefix(row.CIDR); err == nil && p.Contains(ip) {
			return []Finding{fact("blocklist", "Spamhaus DROP: "+row.CIDR+" ("+row.SBLID+")", link)}, nil
		}
	}
	return nil, nil
}

func feodo(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.GetList(ctx, "https://feodotracker.abuse.ch/downloads/ipblocklist.json")
	if err != nil {
		return nil, err
	}
	var list []struct{ IP_Address, Malware, Status, Last_Online string }
	if err := decode(r, &list); err != nil {
		return nil, err
	}
	for _, x := range list {
		if x.IP_Address == seed.Value {
			return []Finding{fact("blocklist", "Feodo Tracker: "+x.Malware+", "+x.Status+", остання активність "+x.Last_Online,
				"https://feodotracker.abuse.ch/browse/host/"+x.IP_Address+"/")}, nil
		}
	}
	return nil, nil
}

// dnsbl asks spam lists through DNS. Spamhaus is left out: it refuses public resolvers.
func dnsbl(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	ip, _ := netip.ParseAddr(seed.Value)
	if !ip.Is4() {
		return nil, nil
	}
	b := ip.As4()
	reversed := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	listed := netip.MustParsePrefix("127.0.0.0/24") // 127.255.255.x means the list refused to answer
	var out []Finding
	var errs []error
	for _, l := range [][2]string{{"SpamCop", "bl.spamcop.net"}, {"DroneBL", "dnsbl.dronebl.org"}} {
		ips, err := env.DNS.LookupNetIP(ctx, "ip4", rooted(reversed+"."+l[1]))
		if err = dnsErr(err); err != nil {
			errs = append(errs, err)
			continue
		}
		if slices.ContainsFunc(ips, listed.Contains) {
			out = append(out, fact("blocklist", l[0], ""))
		}
	}
	if len(errs) == 2 {
		return nil, errs[0]
	}
	return out, nil
}

func clouds(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	ip, _ := netip.ParseAddr(seed.Value)
	var out []Finding
	r, err := env.Client.GetList(ctx, "https://ip-ranges.amazonaws.com/ip-ranges.json")
	if err != nil {
		return nil, err
	}
	var aws struct {
		Prefixes []struct {
			IP_Prefix, IPv6_Prefix, Region, Service string
		}
		IPv6_Prefixes []struct{ IPv6_Prefix, Region, Service string }
	}
	if err := decode(r, &aws); err != nil {
		return nil, err
	}
	found := map[string][]string{} // region -> services
	var regions []string
	check := func(prefix, region, service string) {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Contains(ip) {
			if found[region] == nil {
				regions = append(regions, region)
			}
			if !slices.Contains(found[region], service) {
				found[region] = append(found[region], service)
			}
		}
	}
	for _, p := range aws.Prefixes {
		check(p.IP_Prefix, p.Region, p.Service)
	}
	for _, p := range aws.IPv6_Prefixes {
		check(p.IPv6_Prefix, p.Region, p.Service)
	}
	for _, region := range regions {
		out = append(out, fact("cloud", "AWS "+region+" ("+strings.Join(found[region], ", ")+")", "https://ip-ranges.amazonaws.com/ip-ranges.json"))
	}
	link := "https://www.cloudflare.com/ips-v4"
	if ip.Is6() {
		link = "https://www.cloudflare.com/ips-v6"
	}
	r, err = env.Client.GetList(ctx, link)
	if err != nil {
		return out, err
	}
	if err := r.Err(); err != nil {
		return out, err
	}
	for _, line := range strings.Fields(string(r.Body)) {
		if p, err := netip.ParsePrefix(line); err == nil && p.Contains(ip) {
			out = append(out, fact("cloud", "Cloudflare", link))
			break
		}
	}
	return out, nil
}

// peeringDB describes the network operator that announces the IP.
func peeringDB(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://stat.ripe.net/data/network-info/data.json?sourceapp=nyshka&resource="+seed.Value, nil)
	if err != nil {
		return nil, err
	}
	var info struct{ Data struct{ ASNs []string } }
	if err := decode(r, &info); err != nil || len(info.Data.ASNs) == 0 {
		return nil, err
	}
	r, err = env.Client.Get(ctx, "https://www.peeringdb.com/api/net?asn="+url.QueryEscape(info.Data.ASNs[0]), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var nets struct {
		Data []struct {
			ID                       int
			Name, Website, Info_Type string
		}
	}
	if err := decode(r, &nets); err != nil || len(nets.Data) == 0 {
		return nil, err
	}
	n := nets.Data[0]
	link := fmt.Sprintf("https://www.peeringdb.com/net/%d", n.ID)
	out := []Finding{fact("org", n.Name, link)}
	if webURL(n.Website) != "" {
		out = append(out, fact("link", n.Website, link))
	}
	if n.Info_Type != "" {
		out = append(out, fact("tag", "PeeringDB: "+n.Info_Type, link))
	}
	return out, nil
}

// geoLite places the IP by the free MaxMind base. It is often wrong, so it stays a guess.
func geoLite(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://stat.ripe.net/data/maxmind-geo-lite/data.json?sourceapp=nyshka&resource="+seed.Value, nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Data struct {
			Located_Resources []struct {
				Locations []struct{ Country, City string }
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, res := range body.Data.Located_Resources {
		for _, l := range res.Locations {
			if l.Country != "" && l.Country != "?" {
				place := strings.TrimPrefix(l.City+", "+l.Country, ", ")
				out = append(out, guess("location", place, "https://stat.ripe.net/"+seed.Value))
			}
		}
	}
	return Merge(out), nil
}

// ---- nick ----

// githubKeys shows the fingerprints of public keys: the same key elsewhere means the same owner.
func githubKeys(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(seed.Value) {
		return nil, nil
	}
	base := "https://github.com/" + seed.Value
	r, err := env.Client.Get(ctx, base+".keys", nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	var out []Finding
	for _, line := range strings.Split(string(r.Body), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		out = append(out, guess("ssh_key", "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:])+" ("+f[0]+")", base+".keys"))
	}
	r, err = env.Client.Get(ctx, base+".gpg", nil)
	if err != nil || r.Status != 200 {
		return out, err
	}
	for _, uid := range gpgUserIDs(r.Body) {
		name, _, _ := strings.Cut(uid, " <")
		if name = strings.TrimSpace(name); name != "" && !strings.Contains(name, "@") {
			out = append(out, guess("name", name, base+".gpg"))
		}
		for _, e := range findEmails(uid) {
			out = append(out, guess("email", e, base+".gpg"))
		}
	}
	return Merge(out), nil
}

// gpgUserIDs reads the user IDs ("Name <email>") from armored OpenPGP keys.
func gpgUserIDs(armored []byte) (out []string) {
	var data []byte
	var b64 strings.Builder
	state := 0 // 0: outside, 1: headers, 2: body
	for _, line := range strings.Split(string(armored), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-----BEGIN PGP"):
			state = 1
		case state == 1 && line == "":
			state = 2
		case state == 2 && (strings.HasPrefix(line, "=") || strings.HasPrefix(line, "-----END")):
			if raw, err := base64.StdEncoding.DecodeString(b64.String()); err == nil {
				data = append(data, raw...)
			}
			b64.Reset()
			state = 0
		case state == 2:
			b64.WriteString(line)
		}
	}
	for len(data) > 1 && data[0]&0x80 != 0 {
		var tag, n, hdr int
		h := data[0]
		if h&0x40 != 0 { // new packet format
			tag = int(h & 0x3f)
			switch l := int(data[1]); {
			case l < 192:
				n, hdr = l, 2
			case l < 224 && len(data) > 2:
				n, hdr = (l-192)<<8+int(data[2])+192, 3
			case l == 255 && len(data) > 5:
				n, hdr = int(binary.BigEndian.Uint32(data[2:6])), 6
			default: // partial lengths never occur in keys
				return out
			}
		} else {
			tag = int(h>>2) & 0x0f
			switch {
			case h&3 == 0:
				n, hdr = int(data[1]), 2
			case h&3 == 1 && len(data) > 2:
				n, hdr = int(binary.BigEndian.Uint16(data[1:3])), 3
			case h&3 == 2 && len(data) > 4:
				n, hdr = int(binary.BigEndian.Uint32(data[1:5])), 5
			default:
				return out
			}
		}
		if n < 0 || hdr+n > len(data) {
			return out
		}
		if tag == 13 {
			out = append(out, Clean(string(data[hdr:hdr+n])))
		}
		data = data[hdr+n:]
	}
	return out
}

// verifiedLinks reads Mastodon profile fields: a link with verified_at points back at the profile.
func verifiedLinks(site string, doc any, profile string) (out []Finding) {
	obj, _ := doc.(map[string]any)
	fields, _ := obj["fields"].([]any)
	for _, f := range fields {
		m, _ := f.(map[string]any)
		value, _ := m["value"].(string)
		if m["verified_at"] == nil {
			continue
		}
		for _, l := range hrefs(value) {
			if l = asLink(l); l != "" {
				out = append(out, Finding{"cross_link", site + " ↔ " + l, Fact, []Evidence{{URL: profile}}})
			}
		}
	}
	return out
}

// fediSearch finds the same name on other Fediverse servers known to mastodon.social.
func fediSearch(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://mastodon.social/api/v2/search?type=accounts&limit=40&q="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Accounts []struct{ Acct, Username, URL string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, a := range body.Accounts {
		if strings.EqualFold(a.Username, seed.Value) && strings.Contains(a.Acct, "@") && webURL(a.URL) != "" && len(out) < 20 {
			out = append(out, guess("account", "Fediverse: "+a.Acct, a.URL))
		}
	}
	return out, nil
}

// ---- email ----

var (
	maCountRe = regexp.MustCompile(`(\d+) matches`)
	maListRe  = regexp.MustCompile(`href="/([^/"@]+@[^/"]+)/msg\d+\.html"`)
)

// mailArchive counts letters in public mailing lists. It searches the text too, so it is a guess.
func mailArchive(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://www.mail-archive.com/search?l=all&q=" + url.QueryEscape(`"`+seed.Value+`"`)
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if bytes.Contains(r.Body, []byte("No matches were found")) {
		return nil, nil
	}
	m := maCountRe.FindSubmatch(r.Body)
	if m == nil {
		return nil, errLayout
	}
	out := []Finding{guess("mention", string(m[1])+" листів у публічних розсилках", link)}
	var lists []string
	for _, l := range maListRe.FindAllSubmatch(r.Body, -1) {
		if name := string(l[1]); !slices.Contains(lists, name) && len(lists) < 10 {
			lists = append(lists, name)
			out = append(out, guess("mention", name, "https://www.mail-archive.com/search?l="+url.QueryEscape(name)+"&q="+url.QueryEscape(`"`+seed.Value+`"`)))
		}
	}
	return out, nil
}

// orcid finds researchers who made this address public in their record.
func orcid(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://pub.orcid.org/v3.0/expanded-search/?q="+url.QueryEscape(`email:"`+seed.Value+`"`),
		map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	var body struct {
		Result []struct {
			ID          string   `json:"orcid-id"`
			Given       string   `json:"given-names"`
			Family      string   `json:"family-names"`
			Institution []string `json:"institution-name"`
		} `json:"expanded-result"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, p := range body.Result {
		link := "https://orcid.org/" + p.ID
		out = append(out, fact("account", "ORCID", link))
		if name := strings.TrimSpace(p.Given + " " + p.Family); name != "" {
			out = append(out, fact("name", name, link))
		}
		for _, i := range p.Institution {
			out = append(out, fact("org", i, link))
		}
	}
	return out, nil
}

// ---- phone ----

var siaRe = regexp.MustCompile(`Положительных оценок: (\d+) из (\d+)`)

// shouldIAnswer shows how people rated calls from the number.
func shouldIAnswer(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://www.shouldianswer.net/phone-number/" + strings.TrimPrefix(seed.Value, "+")
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if m := siaRe.FindSubmatch(r.Body); m != nil {
		return []Finding{guess("rating", "ShouldIAnswer: "+string(m[1])+" позитивних оцінок із "+string(m[2]), link)}, nil
	}
	if bytes.Contains(r.Body, []byte("пока нет")) {
		return nil, nil
	}
	return nil, errLayout
}

var digitsRe = regexp.MustCompile(`[0-9]+$`)

// baseNick is the nick without case, separators and a trailing number: "Te.st_123" and "test" are the same base.
func baseNick(nick string) string {
	s := strings.ToLower(strings.NewReplacer(".", "", "_", "", "-", "").Replace(nick))
	if t := digitsRe.ReplaceAllString(s, ""); t != "" {
		return t
	}
	return s
}

// similarNicks searches sites that list accounts by name and keeps other spellings of the same nick:
// bob_stone, Bob.Stone, bobstone99. A longer word such as bobstonefan is someone else.
func similarNicks(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	base := baseNick(seed.Value)
	if len(base) < 3 {
		return nil, nil
	}
	var out []Finding
	add := func(nick, link string) {
		if baseNick(nick) == base && !strings.EqualFold(nick, seed.Value) && webURL(link) != "" && len(out) < 50 {
			out = append(out, guess("nick", nick, link))
		}
	}
	var errs []error
	get := func(link string, v any) bool {
		r, err := env.Client.Get(ctx, link, nil)
		if err == nil {
			err = decode(r, v)
		}
		if err != nil {
			errs = append(errs, err)
		}
		return err == nil
	}
	var gh struct {
		Items []struct{ Login, HTML_URL string }
	}
	if get("https://api.github.com/search/users?per_page=100&q="+url.QueryEscape(base+" in:login"), &gh) {
		for _, u := range gh.Items {
			add(u.Login, u.HTML_URL)
		}
	}
	var bsky struct{ Actors []struct{ Handle string } }
	if get("https://public.api.bsky.app/xrpc/app.bsky.actor.searchActorsTypeahead?limit=100&q="+url.QueryEscape(base), &bsky) {
		for _, a := range bsky.Actors {
			name, ok := strings.CutSuffix(a.Handle, ".bsky.social")
			if !ok { // an own domain: its first label is the name
				name, _, _ = strings.Cut(a.Handle, ".")
			}
			add(name, "https://bsky.app/profile/"+a.Handle)
		}
	}
	var masto struct {
		Accounts []struct{ Acct, Username, URL string }
	}
	if get("https://mastodon.social/api/v2/search?type=accounts&limit=40&q="+url.QueryEscape(base), &masto) {
		for _, a := range masto.Accounts {
			add(a.Username, a.URL)
		}
	}
	if len(errs) == 3 {
		return nil, errs[0]
	}
	return out, nil
}

var (
	lyzemPostRe  = regexp.MustCompile(`(?s)search-result-descr">\s*<a href="([^"]+)"[^>]*>(.*?)</a>`)
	lyzemCountRe = regexp.MustCompile(`(\d+) results`)
)

// telegramPosts finds public Telegram posts that name the nick, through the Lyzem index.
// It knows channels, not who wrote in a group, and its search is fuzzy: only posts with the nick as a word stay.
func telegramPosts(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://lyzem.com/search?f=messages&per-page=50&q="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if !lyzemCountRe.Match(r.Body) {
		return nil, errLayout
	}
	word := regexp.MustCompile(`(?i)(^|[^\pL\pN_])` + regexp.QuoteMeta(seed.Value) + `($|[^\pL\pN_])`)
	var out []Finding
	for _, m := range lyzemPostRe.FindAllSubmatch(r.Body, -1) {
		link := webURL(html.UnescapeString(string(m[1])))
		text := strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(string(m[2]), ""))), " ")
		if !strings.HasPrefix(link, "https://t.me/") || !word.MatchString(text) || len(out) >= 20 {
			continue
		}
		if r := []rune(text); len(r) > 300 {
			text = string(r[:300]) + "…"
		}
		out = append(out, guess("mention", strings.TrimPrefix(link, "https://")+": "+text, link))
	}
	return Merge(out), nil
}
