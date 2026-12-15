package token

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSealAndOpenRoundTrip(t *testing.T) {
	kr, err := NewKeyRing(1, map[int]string{1: "super-secret-key"})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	tok, err := kr.Seal(MintRequest{
		TargetURL: "https://storage.internal.example/archive/build-42.zip",
		Filename:  "build-42.zip",
		TTL:       10 * time.Minute,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if strings.Contains(tok, "storage.internal.example") {
		t.Fatalf("token leaked target url in plaintext: %s", tok)
	}

	got, err := kr.Open(tok, netip.Addr{}, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.TargetURL != "https://storage.internal.example/archive/build-42.zip" {
		t.Fatalf("unexpected TargetURL: %q", got.TargetURL)
	}
	if got.Filename != "build-42.zip" {
		t.Fatalf("unexpected Filename: %q", got.Filename)
	}
	if got.KeyID != 1 {
		t.Fatalf("unexpected KeyID: %d", got.KeyID)
	}
}

func TestTokenExpiry(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	tok, err := kr.Seal(MintRequest{
		TargetURL: "https://example.com/file.bin",
		TTL:       time.Minute,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := kr.Open(tok, netip.Addr{}, now.Add(2*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, err := kr.Open(tok, netip.Addr{}, now.Add(61*time.Second)); err != nil {
		t.Fatalf("expected expiry leeway to accept token, got %v", err)
	}
}

func TestTamperedTokenRejected(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Now().UTC()

	tok, err := kr.Seal(MintRequest{
		TargetURL: "https://example.com/file.bin",
		TTL:       time.Hour,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	parts := strings.Split(tok, ".")
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(sig)

	if _, err := kr.Open(tampered, netip.Addr{}, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	now := time.Now().UTC()

	oldRing, _ := NewKeyRing(1, map[int]string{1: "old-secret-0123456789"})
	tokFromOld, err := oldRing.Seal(MintRequest{
		TargetURL: "https://example.com/legacy.zip",
		TTL:       time.Hour,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	rotatedRing, _ := NewKeyRing(2, map[int]string{
		1: "old-secret-0123456789",
		2: "new-secret-0123456789",
	})

	if _, err := rotatedRing.Open(tokFromOld, netip.Addr{}, now); err != nil {
		t.Fatalf("expected old token to verify after rotation, got %v", err)
	}

	tokFromNew, err := rotatedRing.Seal(MintRequest{
		TargetURL: "https://example.com/fresh.zip",
		TTL:       time.Hour,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal new: %v", err)
	}
	got, err := rotatedRing.Open(tokFromNew, netip.Addr{}, now)
	if err != nil {
		t.Fatalf("Open new: %v", err)
	}
	if got.KeyID != 2 {
		t.Fatalf("expected KeyID 2, got %d", got.KeyID)
	}
}

func TestIPAndCIDRBinding(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Now().UTC()

	tests := []struct {
		name     string
		bound    string
		clientIP string
		wantErr  error
	}{
		{"exact ipv4 match", "203.0.113.10", "203.0.113.10", nil},
		{"exact ipv4 mismatch", "203.0.113.10", "203.0.113.11", ErrIPMismatch},
		{"ipv6 /64 match", "2409:40e5:2042:c643::/64", "2409:40e5:2042:c643::99", nil},
		{"ipv6 /64 mismatch", "2409:40e5:2042:c643::/64", "2409:40e5:2042:c644::1", ErrIPMismatch},
		{"ipv4-mapped ipv6 match", "203.0.113.10", "::ffff:203.0.113.10", nil},
		{"missing client ip", "203.0.113.0/24", "", ErrIPMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := kr.Seal(MintRequest{
				TargetURL: "https://example.com/a.zip",
				ClientIP:  tc.bound,
				TTL:       time.Minute,
				Now:       now,
			})
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			var ip netip.Addr
			if tc.clientIP != "" {
				ip = netip.MustParseAddr(tc.clientIP)
			}
			_, err = kr.Open(tok, ip, now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestASNAndMaxDownloadsClaims(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Now().UTC()

	tok, err := kr.Seal(MintRequest{
		TargetURL:    "https://example.com/a.zip",
		ASN:          55836,
		MaxDownloads: 2,
		TTL:          time.Minute,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := kr.OpenWithASN(tok, netip.Addr{}, 0, now); !errors.Is(err, ErrASNMismatch) {
		t.Fatalf("expected ErrASNMismatch for missing ASN, got %v", err)
	}
	if _, err := kr.OpenWithASN(tok, netip.Addr{}, 13335, now); !errors.Is(err, ErrASNMismatch) {
		t.Fatalf("expected ErrASNMismatch for wrong ASN, got %v", err)
	}

	got, err := kr.OpenWithASN(tok, netip.Addr{}, 55836, now)
	if err != nil {
		t.Fatalf("OpenWithASN: %v", err)
	}
	if got.BoundASN != 55836 || got.MaxDownloads != 2 || got.ID == "" {
		t.Fatalf("unexpected verified token: %+v", got)
	}
}

func TestSealValidation(t *testing.T) {
	kr, err := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tests := []struct {
		name string
		req  MintRequest
		want error
	}{
		{"zero ttl", MintRequest{TargetURL: "https://example.com/a", Now: now}, ErrInvalidTTL},
		{"negative ttl", MintRequest{TargetURL: "https://example.com/a", TTL: -time.Minute, Now: now}, ErrInvalidTTL},
		{"sub-second ttl", MintRequest{TargetURL: "https://example.com/a", TTL: 500 * time.Millisecond, Now: now}, ErrInvalidTTL},
		{"negative downloads", MintRequest{TargetURL: "https://example.com/a", TTL: time.Minute, MaxDownloads: -1, Now: now}, ErrInvalidMaxDownloads},
		{"bad scheme", MintRequest{TargetURL: "file:///etc/passwd", TTL: time.Minute, Now: now}, ErrInvalidTarget},
		{"userinfo", MintRequest{TargetURL: "https://user:pass@example.com/a", TTL: time.Minute, Now: now}, ErrInvalidTarget},
		{"bad client ip", MintRequest{TargetURL: "https://example.com/a", ClientIP: "nope", TTL: time.Minute, Now: now}, ErrInvalidClientIP},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := kr.Seal(tc.req); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSealRejectsOversizedToken(t *testing.T) {
	kr, err := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	req := MintRequest{
		TargetURL: "https://example.com/" + strings.Repeat("a", maxTokenSize),
		TTL:       time.Minute,
		Now:       time.Now().UTC(),
	}
	if _, err := kr.Seal(req); !errors.Is(err, ErrTokenTooLong) {
		t.Fatalf("got %v, want %v", err, ErrTokenTooLong)
	}
}

func TestNewKeyRingValidation(t *testing.T) {
	if _, err := NewKeyRing(1, nil); err == nil {
		t.Fatal("expected empty key map to be rejected")
	}
	if _, err := NewKeyRing(2, map[int]string{1: "0123456789abcdef"}); err == nil {
		t.Fatal("expected missing active key to be rejected")
	}
	if _, err := NewKeyRing(1, map[int]string{1: "short"}); err == nil {
		t.Fatal("expected short secret to be rejected")
	}
}

func TestOpenRejectsOversizedAndMalformed(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Now().UTC()
	for _, raw := range []string{"", "v1", "v2.abc.def", strings.Repeat("a", maxTokenSize+1)} {
		if _, err := kr.Open(raw, netip.Addr{}, now); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}

func FuzzOpen(f *testing.F) {
	kr, _ := NewKeyRing(1, map[int]string{1: "0123456789abcdef"})
	now := time.Now().UTC()
	f.Add("v1.e30.e30")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = kr.Open(raw, netip.MustParseAddr("203.0.113.1"), now)
	})
}
