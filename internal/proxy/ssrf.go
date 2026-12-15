package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
)

var (
	ErrBlockedScheme  = errors.New("upstream scheme must be http or https")
	ErrPrivateAddress = errors.New("upstream address is not allowed")
	ErrBlockedPort    = errors.New("upstream port is not allowed")
	ErrInvalidTarget  = errors.New("invalid upstream url")
)

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func isBlockedIP(ip netip.Addr) bool {
	addr := ip.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Streamer) validateTarget(ctx context.Context, raw string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || target.Host == "" {
		return nil, ErrInvalidTarget
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, ErrBlockedScheme
	}
	if target.User != nil {
		return nil, ErrInvalidTarget
	}
	if s.opts.AllowPrivateUpstream {
		return target, nil
	}

	port := defaultPort(target.Scheme)
	if rawPort := target.Port(); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return nil, ErrInvalidTarget
		}
		port = p
	}
	if _, ok := s.allowedPorts[port]; !ok {
		return nil, ErrBlockedPort
	}

	host := target.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedIP(ip) {
			return nil, ErrPrivateAddress
		}
		return target, nil
	}

	ips, err := s.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("%w: no addresses for %s", ErrInvalidTarget, host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return nil, ErrPrivateAddress
		}
	}
	return target, nil
}

func (s *Streamer) checkDialAddress(_ context.Context, _, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrPrivateAddress
	}
	if isBlockedIP(addrPort.Addr()) {
		return ErrPrivateAddress
	}
	if _, ok := s.allowedPorts[int(addrPort.Port())]; !ok {
		return ErrBlockedPort
	}
	return nil
}

func defaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}
