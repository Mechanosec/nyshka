package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
)

// Sources, redirects and answers of other servers name the addresses nyshka asks:
// none of them may lead it into the local network, whatever DNS says at the moment.
func TestClientReachesOnlyPublicAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }))
	defer srv.Close()
	_, _, err := NewClient().once(t.Context(), srv.URL, nil, nil)
	if !errors.Is(err, errNotPublic) {
		t.Fatalf("reached %s: %v", srv.URL, err)
	}
	for addr, public := range map[string]bool{
		"8.8.8.8": true, "2606:4700:4700::1111": true, "93.184.216.34": true,
		"127.0.0.1": false, "10.0.0.5": false, "172.16.1.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "198.18.0.1": false, "192.0.0.8": false, "240.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "fc00::1": false, "fe80::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false,
		"64:ff9b::a00:1": false, "64:ff9b:1::1": false, "2002:a00:1::1": false, "2001::1": false, "ff02::1": false,
		"::a00:1": false, "::ffff:0:a00:1": false, "fec0::1": false, "100::1": false, "2001:db8::1": false, "4000::1": false,
		"192.0.2.1": false, "198.51.100.1": false, "203.0.113.1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("%s: public %v", addr, got)
		}
	}
}

// Through a proxy the client never dials the target, so the target is checked before the proxy is used,
// and only the proxy's own host and port are let through.
func TestProxyTargetChecked(t *testing.T) {
	for _, c := range []struct {
		target string
		ok     bool
	}{{"https://127.0.0.1/", false}, {"https://[::1]/", false}, {"https://8.8.8.8/", true}} {
		req, _ := http.NewRequest("GET", c.target, nil)
		_, err := checkProxied(func(*http.Request) (*url.URL, error) { return url.Parse("http://127.0.0.1:3128") })(req)
		if (err == nil) != c.ok {
			t.Error(c.target, err)
		}
	}
	allowed := proxyAddrs(func(string) string { return "http://127.0.0.1:3128" })
	if !allowed["127.0.0.1:3128"] || allowed["127.0.0.1:8080"] {
		t.Error(allowed)
	}
}
