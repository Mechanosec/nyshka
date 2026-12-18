package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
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

// publicTransport checks each address when it connects, after DNS and after every redirect,
// so neither a redirect nor a name that changes its address reaches the local network.
// Proxies from the environment are not used: a proxy dials the target itself, past this check.
func publicTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip, err := netip.ParseAddr(host); err != nil || !publicAddr(ip) {
				return errNotPublic
			}
			return nil
		}}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = dialer.DialContext
	t.Proxy = nil
	return t
}
