package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"syscall"
	"time"
)

var errNotPublic = errors.New("адреса не в публічному інтернеті, nyshka туди не ходить")

var (
	// globalIPv6 is where the public IPv6 internet lives; everything outside is local or special.
	globalIPv6 = netip.MustParsePrefix("2000::/3")
	// nonPublic are ranges that IsPrivate and friends miss: shared, benchmark, documentation and
	// reserved space, and IPv6 prefixes that carry an IPv4 address inside (NAT64, 6to4, Teredo).
	nonPublic = func() (out []netip.Prefix) {
		for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
			"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "2001:db8::/32"} {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}()
)

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// proxyAddrs are the exact "address:port" of proxies set in the environment: the only local
// addresses the client may connect to.
func proxyAddrs(getenv func(string) string) map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		u, err := url.Parse(getenv(name))
		if err != nil || u.Host == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"https": "443", "socks5": "1080"}[u.Scheme]
			if port == "" {
				port = "80"
			}
		}
		addrs, _ := net.LookupHost(u.Hostname()) // a literal address comes back as itself
		for _, a := range addrs {
			out[net.JoinHostPort(a, port)] = true
		}
	}
	return out
}

// checkProxied checks the target of a request that goes through a proxy: the client then dials
// only the proxy, so the dial-time check never sees the target.
// ponytail: resolves the name here and the proxy resolves it again; a proxy of the user's own is trusted with that.
func checkProxied(proxy func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(r *http.Request) (*url.URL, error) {
		p, err := proxy(r)
		if p == nil || err != nil {
			return p, err
		}
		host := r.URL.Hostname()
		if ip, err := netip.ParseAddr(host); err == nil {
			if !publicAddr(ip) {
				return nil, errNotPublic
			}
			return p, nil
		}
		ips, err := net.DefaultResolver.LookupNetIP(r.Context(), "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !publicAddr(ip) {
				return nil, errNotPublic
			}
		}
		return p, nil
	}
}

// publicTransport checks each address when it connects, after DNS and after every redirect,
// so neither a redirect nor a name that changes its address reaches the local network.
func publicTransport() *http.Transport {
	proxies := proxyAddrs(os.Getenv)
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip, err := netip.ParseAddr(host); err != nil || !publicAddr(ip) && !proxies[address] {
				return errNotPublic
			}
			return nil
		}}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = dialer.DialContext
	t.Proxy = checkProxied(t.Proxy)
	return t
}
