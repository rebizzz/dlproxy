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

	// Ensure the upstream URL is encrypted, not plaintext in the token.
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
	kr, _ := NewKeyRing(1, map[int]string{1: "secret"})
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	tok, err := kr.Seal(MintRequest{
		TargetURL: "https://example.com/file.bin",
		TTL:       time.Minute,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := kr.Open(tok, netip.Addr{}, now.Add(61*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestTamperedTokenRejected(t *testing.T) {
	kr, _ := NewKeyRing(1, map[int]string{1: "secret"})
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
	// Flip a character in the signature.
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

	oldRing, _ := NewKeyRing(1, map[int]string{1: "old-secret"})
	tokFromOld, err := oldRing.Seal(MintRequest{
		TargetURL: "https://example.com/legacy.zip",
		TTL:       time.Hour,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	rotatedRing, _ := NewKeyRing(2, map[int]string{
		1: "old-secret",
		2: "new-secret",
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
	kr, _ := NewKeyRing(1, map[int]string{1: "secret"})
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
	kr, _ := NewKeyRing(1, map[int]string{1: "secret"})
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
