package clientip

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Parse returns the IP from a bare host or host:port pair.
func Parse(hostport string) netip.Addr {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// FromRequest resolves the client IP using the trusted proxy lists.
func FromRequest(r *http.Request, trusted, trustedCDN []netip.Prefix) netip.Addr {
	peer := Parse(r.RemoteAddr)
	isTrustedPeer := IsTrusted(peer, trusted)
	if !isTrustedPeer && !IsTrusted(peer, trustedCDN) {
		return peer
	}

	if IsTrusted(peer, trustedCDN) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if addr, err := netip.ParseAddr(cf); err == nil {
				return addr.Unmap()
			}
		}
	}
	if !isTrustedPeer {
		return peer
	}

	hops := forwardedFor(r)
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer
		}
		addr = addr.Unmap()
		if !IsTrusted(addr, trusted) {
			return addr
		}
	}

	if len(hops) > 0 {
		if addr, err := netip.ParseAddr(hops[0]); err == nil {
			return addr.Unmap()
		}
	}
	return peer
}

// IsTrusted reports whether ip belongs to a trusted prefix.
func IsTrusted(ip netip.Addr, trusted []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	for _, prefix := range trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func forwardedFor(r *http.Request) []string {
	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, hop := range strings.Split(header, ",") {
			if hop = strings.TrimSpace(hop); hop != "" {
				hops = append(hops, hop)
			}
		}
	}
	return hops
}
