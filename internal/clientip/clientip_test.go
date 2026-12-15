package clientip

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"203.0.113.10:1234", "203.0.113.10"},
		{"203.0.113.10", "203.0.113.10"},
		{"[2409:40e5:2042:c643::1]:443", "2409:40e5:2042:c643::1"},
		{"2409:40e5:2042:c643::1", "2409:40e5:2042:c643::1"},
		{"::ffff:203.0.113.10", "203.0.113.10"},
		{"not-an-ip", "invalid IP"},
		{"", "invalid IP"},
	}
	for _, tc := range tests {
		if got := Parse(tc.in); got.String() != tc.want {
			t.Errorf("Parse(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFromRequest(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2409:40e5::/32"),
	}
	trustedCDN := []netip.Prefix{
		netip.MustParsePrefix("10.5.0.0/16"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}

	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{
			name:       "untrusted peer ignores forwarding headers",
			remoteAddr: "198.51.100.9:1234",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1"},
			want:       "198.51.100.9",
		},
		{
			name:       "trusted peer uses X-Forwarded-For",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1"},
			want:       "203.0.113.1",
		},
		{
			name:       "CDN peer uses Cloudflare header",
			remoteAddr: "10.5.1.1:1234",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.1"},
			want:       "203.0.113.7",
		},
		{
			name:       "IPv4-mapped hop is unmapped",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "::ffff:203.0.113.1"},
			want:       "203.0.113.1",
		},
		{
			name:       "CDN-only peer uses Cloudflare header",
			remoteAddr: "192.0.2.50:1234",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.1"},
			want:       "203.0.113.7",
		},
		{
			name:       "CDN-only peer without Cloudflare header uses peer",
			remoteAddr: "192.0.2.50:1234",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1"},
			want:       "192.0.2.50",
		},
		{
			name:       "non-CDN trusted peer ignores Cloudflare header",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.1"},
			want:       "203.0.113.1",
		},
		{
			name:       "client-supplied prefix is discarded",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "1.2.3.4, 203.0.113.1"},
			want:       "203.0.113.1",
		},
		{
			name:       "multiple trusted hops are skipped",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1, 10.9.9.9, 10.1.2.3"},
			want:       "203.0.113.1",
		},
		{
			name:       "trusted IPv6 hop",
			remoteAddr: "[2409:40e5::1]:443",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1"},
			want:       "203.0.113.1",
		},
		{
			name:       "malformed hop fails closed to peer",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1, garbage"},
			want:       "10.1.2.3",
		},
		{
			name:       "all hops trusted falls back to left-most",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"X-Forwarded-For": "10.8.8.8, 10.9.9.9"},
			want:       "10.8.8.8",
		},
		{
			name:       "no forwarding headers uses peer",
			remoteAddr: "10.1.2.3:1234",
			want:       "10.1.2.3",
		},
		{
			name:       "invalid remote addr",
			remoteAddr: "garbage",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.1"},
			want:       "invalid IP",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			if got := FromRequest(r, trusted, trustedCDN); got.String() != tc.want {
				t.Fatalf("FromRequest() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFromRequestMultipleHeaderValues(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.1.2.3:1234"
	r.Header.Add("X-Forwarded-For", "1.2.3.4")
	r.Header.Add("X-Forwarded-For", "203.0.113.1, 10.1.2.3")

	got := FromRequest(r, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)
	if got.String() != "203.0.113.1" {
		t.Fatalf("FromRequest() = %q, want 203.0.113.1", got)
	}
}
