package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type fakeDNS struct {
	ip  []netip.Addr
	mx  []*net.MX
	ns  []*net.NS
	txt map[string][]string
	ptr []string
	err error
}

// rooted rejects names without the final dot: the system resolver would also
// try them under the local search domain and return records of another host.
func (f fakeDNS) rooted(name string) error {
	if !strings.HasSuffix(name, ".") {
		return errors.New("name is not rooted: " + name)
	}
	return f.err
}

func (f fakeDNS) LookupNetIP(_ context.Context, _, n string) ([]netip.Addr, error) {
	return f.ip, f.rooted(n)
}
func (f fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) { return f.mx, f.rooted(n) }
func (f fakeDNS) LookupNS(_ context.Context, n string) ([]*net.NS, error) { return f.ns, f.rooted(n) }
func (f fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	return f.txt[strings.TrimSuffix(n, ".")], f.rooted(n)
}
func (f fakeDNS) LookupAddr(context.Context, string) ([]string, error) { return f.ptr, f.err }

// runSource runs one named source and returns "type=value" strings.
func runSource(t *testing.T, sources []Source, name string, env *Env, seed Seed) ([]string, []Finding, error) {
	t.Helper()
	i := slices.IndexFunc(sources, func(s Source) bool { return s.Name == name })
	if i < 0 {
		t.Fatalf("no source %q", name)
	}
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	f, err := sources[i].Run(context.Background(), env, seed)
	var flat []string
	for _, x := range f {
		flat = append(flat, x.Type+"="+x.Value)
	}
	return flat, f, err
}

func domainRun(t *testing.T, name, domain string, env *Env) ([]string, error) {
	got, _, err := runSource(t, DomainSources(domain), name, env, Seed{KindDomain, domain})
	return got, err
}

func wantList(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

const crtURL = "https://crt.sh/?q=%25.example.com&output=json"

func TestCrtshFilters(t *testing.T) {
	body := `[{"name_value":"*.a.example.com\nsubjectname@example.com\nexample.com\nevil-example.com\nB.example.com"}]`
	got, err := domainRun(t, "crt.sh", "example.com", &Env{Client: stubClient(t, map[string]Response{crtURL: {200, []byte(body)}})})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=a.example.com", "subdomain=b.example.com")
}

func TestCrtshStatus(t *testing.T) {
	for _, c := range []struct {
		resp Response
		fail bool
	}{{Response{404, nil}, true}, {Response{200, []byte("[]")}, false}, {Response{200, []byte("<html>")}, true}} {
		got, err := domainRun(t, "crt.sh", "example.com", &Env{Client: stubClient(t, map[string]Response{crtURL: c.resp})})
		if (err != nil) != c.fail || len(got) != 0 {
			t.Errorf("%d: %v, %v", c.resp.Status, got, err)
		}
	}
}

const rdapBody = `{"status":["active"],
"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}],
"nameservers":[{"ldhName":"NS1.EXAMPLE.NET"}],
"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Best Registrar"]]]}]}`

func TestRDAPWalksUp(t *testing.T) {
	env := &Env{Client: stubClient(t, map[string]Response{
		"https://rdap.org/domain/www.example.com": {404, nil},
		"https://rdap.org/domain/example.com":     {200, []byte(rdapBody)},
	})}
	got, err := domainRun(t, "RDAP", "www.example.com", env)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "registered_domain=example.com", "registrar=Best Registrar", "registered=1995-08-14",
		"expires=2027-08-13", "domain_status=active", "ns=ns1.example.net")
}

// A free name must not inherit the registration data of its public suffix.
func TestRDAPStopsAtPublicSuffix(t *testing.T) {
	for free, suffix := range map[string]string{"nobody.com.ua": "com.ua", "nobody.kyiv.ua": "kyiv.ua", "nobody.co.uk": "co.uk"} {
		env := &Env{Client: stubClient(t, map[string]Response{
			"https://rdap.org/domain/" + free:   {404, nil},
			"https://rdap.org/domain/" + suffix: {200, []byte(rdapBody)},
		})}
		if got, err := domainRun(t, "RDAP", free, env); err != nil || len(got) != 0 {
			t.Errorf("%s: %q, %v", free, got, err)
		}
	}
}

func TestRDAPStatus(t *testing.T) {
	const u = "https://rdap.org/domain/example.com"
	for _, c := range []struct {
		resp Response
		err  string
	}{
		{Response{404, nil}, ""},
		{Response{501, nil}, "HTTP 501"},
		{Response{404, []byte(`{"title":"No RDAP service is available for this resource"}`)}, "не підтримує RDAP"},
	} {
		got, err := domainRun(t, "RDAP", "example.com", &Env{Client: stubClient(t, map[string]Response{u: c.resp})})
		if len(got) != 0 || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%d: %v, %v", c.resp.Status, got, err)
		}
	}
}

func TestDomainDNS(t *testing.T) {
	env := &Env{DNS: fakeDNS{
		ip:  []netip.Addr{netip.MustParseAddr("::ffff:8.8.8.8"), netip.MustParseAddr("2001:4860::1")},
		mx:  []*net.MX{{Host: "mx.example.com.", Pref: 10}},
		ns:  []*net.NS{{Host: "ns.example.com."}},
		txt: map[string][]string{"example.com": {"hello"}},
	}}
	for name, want := range map[string][]string{
		"DNS A/AAAA": {"ip=8.8.8.8", "ip=2001:4860::1"}, "DNS MX": {"mx=mx.example.com"},
		"DNS NS": {"ns=ns.example.com"}, "DNS TXT": {"txt=hello"},
	} {
		got, err := domainRun(t, name, "example.com", env)
		if err != nil {
			t.Error(err)
		}
		wantList(t, got, want...)
	}
}

func TestDNSNotFoundIsEmpty(t *testing.T) {
	for _, name := range []string{"DNS A/AAAA", "DNS MX", "DNS NS", "DNS TXT"} {
		if _, err := domainRun(t, name, "example.com", &Env{DNS: fakeDNS{err: &net.DNSError{IsNotFound: true}}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := domainRun(t, name, "example.com", &Env{DNS: fakeDNS{err: errors.New("servfail")}}); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestWayback(t *testing.T) {
	u := "https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&output=json&fl=original&collapse=urlkey&limit=1000"
	body := `[["original"],["http://Old.example.com:80/a"],["https://example.com/b"]]`
	got, err := domainRun(t, "Wayback", "example.com", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=old.example.com", "archived_url=http://Old.example.com:80/a", "archived_url=https://example.com/b")
}

// .com and .org registries keep only a thin record; the registrar's own RDAP names the owner.
func TestRDAPAsksTheRegistrar(t *testing.T) {
	thin := `{"links":[{"rel":"self","href":"https://rdap.verisign.com/com/v1/domain/example.org"},
		{"rel":"related","href":"https://rdap.registrar.test/domain/EXAMPLE.ORG","type":"application/rdap+json"}],
		"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Best Registrar"]]]}]}`
	full := `{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Redacted for Privacy"],
		["org",{},"text","Example Foundation"],["adr",{},"text",["","","REDACTED FOR PRIVACY","","Oregon","","US"]]]]}]}`
	env := &Env{DNS: fakeDNS{ip: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}, Client: stubClient(t, map[string]Response{
		"https://rdap.org/domain/example.org":            {200, []byte(thin)},
		"https://rdap.registrar.test/domain/EXAMPLE.ORG": {200, []byte(full)},
	})}
	got, err := domainRun(t, "RDAP", "example.org", env)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "registrar=Best Registrar", "site_owner=Example Foundation", "address=Oregon, US")
	// The link comes from another server's answer: it must not lead into the local network.
	for _, c := range []struct{ href, ip string }{{"https://127.0.0.1/x", ""}, {"https://[::1]/x", ""}, {"https://localhost/x", "127.0.0.1"},
		{"https://rdap.registrar.test/x", "10.0.0.5"}, {"https://rdap.registrar.test/x", "169.254.169.254"}, {"https://intranet/x", "93.184.216.34"}} {
		dns := fakeDNS{err: &net.DNSError{IsNotFound: true}}
		if c.ip != "" {
			dns = fakeDNS{ip: []netip.Addr{netip.MustParseAddr(c.ip)}}
		}
		env := &Env{DNS: dns, Client: stubClient(t, map[string]Response{
			"https://rdap.org/domain/example.org": {200, []byte(strings.Replace(thin, "https://rdap.registrar.test/domain/EXAMPLE.ORG", c.href, 1))},
		})}
		if got, _ := domainRun(t, "RDAP", "example.org", env); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "site_owner") }) {
			t.Error(c, got)
		}
	}
}
