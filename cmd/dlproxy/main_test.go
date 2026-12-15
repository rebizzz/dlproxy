package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestRunVersionAndUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &stdout, &stderr); err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(stdout.String(), "dlproxy") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}
	if err := run(context.Background(), []string{"bogus"}, &stdout, &stderr); err == nil {
		t.Fatal("expected an error for an unknown command")
	}
}

func TestParseCIDRs(t *testing.T) {
	got, err := parseCIDRs("10.0.0.0/8, ::ffff:192.0.2.0/120")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	if _, err := parseCIDRs("0.0.0.0/0"); err == nil {
		t.Fatal("expected default route to be rejected")
	}
	if _, err := parseCIDRs("garbage"); err == nil {
		t.Fatal("expected invalid prefix to be rejected")
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("80, 443,8443")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != 80 || got[2] != 8443 {
		t.Fatalf("unexpected ports: %v", got)
	}
	for _, raw := range []string{"", "0", "70000", "abc"} {
		if _, err := parsePorts(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}

func TestLoadKeyRing(t *testing.T) {
	t.Setenv("DLPROXY_ACTIVE_KEY_ID", "2")
	t.Setenv("DLPROXY_KEYS", "1:"+testSecret+",2:"+testSecret)
	if _, err := loadKeyRing(); err != nil {
		t.Fatalf("valid keys: %v", err)
	}

	t.Setenv("DLPROXY_KEYS", "1:"+testSecret+",1:"+testSecret)
	if _, err := loadKeyRing(); err == nil {
		t.Fatal("expected duplicate key id to be rejected")
	}

	t.Setenv("DLPROXY_KEYS", "")
	t.Setenv("DLPROXY_SECRET", "")
	if _, err := loadKeyRing(); err == nil {
		t.Fatal("expected missing secret to be rejected")
	}

	t.Setenv("DLPROXY_SECRET", "short")
	if _, err := loadKeyRing(); err == nil {
		t.Fatal("expected short secret to be rejected")
	}
}

func TestRunServeValidatesConfig(t *testing.T) {
	t.Setenv("DLPROXY_SECRET", testSecret)
	err := run(context.Background(), []string{"serve", "-ttl", "48h", "-max-ttl", "24h"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "ttl") {
		t.Fatalf("expected ttl validation error, got %v", err)
	}
	err = run(context.Background(), []string{"serve", "-ttl", "500ms"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "ttl") {
		t.Fatalf("expected sub-second ttl validation error, got %v", err)
	}
}

func TestRunMintJSON(t *testing.T) {
	t.Setenv("DLPROXY_SECRET", testSecret)
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{
		"mint", "-url", "https://example.com/file.zip", "-json",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.HasPrefix(out.Token, "v1.") || out.ExpiresAt == 0 {
		t.Fatalf("unexpected mint output: %+v", out)
	}
}

func TestParseKeysWithEscapes(t *testing.T) {
	secrets, err := parseKeys(`1:0123456789abcde\,,2:back\\slash0123456789`)
	if err != nil {
		t.Fatal(err)
	}
	if got := secrets[1]; got != "0123456789abcde," {
		t.Fatalf("key 1 = %q", got)
	}
	if got := secrets[2]; got != `back\slash0123456789` {
		t.Fatalf("key 2 = %q", got)
	}

	for _, raw := range []string{"1", "1:a,,2:b", "x:secret"} {
		if _, err := parseKeys(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}

func TestLoadServeConfig(t *testing.T) {
	t.Setenv("DLPROXY_TTL", "2h")
	t.Setenv("DLPROXY_TRUSTED_PROXIES", "10.0.0.0/8")
	t.Setenv("DLPROXY_USAGE_FILE", "/var/lib/dlproxy/usage.json")
	cfg, err := loadServeConfig([]string{"-max-concurrent-per-ip", "3", "-allowed-ports", "443"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.usageFile != "/var/lib/dlproxy/usage.json" {
		t.Fatalf("usage file = %q", cfg.usageFile)
	}
	if cfg.ttl != 2*time.Hour {
		t.Fatalf("ttl=%v", cfg.ttl)
	}
	if cfg.maxConcurrentPerIP != 3 || cfg.maxGlobalConcurrent != 512 {
		t.Fatalf("concurrency=%d/%d", cfg.maxConcurrentPerIP, cfg.maxGlobalConcurrent)
	}
	if len(cfg.allowedPorts) != 1 || cfg.allowedPorts[0] != 443 {
		t.Fatalf("ports=%v", cfg.allowedPorts)
	}
	if len(cfg.trustedProxies) != 1 {
		t.Fatalf("trusted=%v", cfg.trustedProxies)
	}
	if cfg.sessionTTL != 10*time.Minute || cfg.dialTimeout != 10*time.Second {
		t.Fatalf("timeouts=%v/%v", cfg.sessionTTL, cfg.dialTimeout)
	}
}

func TestHealthcheckURL(t *testing.T) {
	t.Setenv("DLPROXY_HEALTH_URL", "http://127.0.0.1:9999/healthz")
	if got := healthcheckURL(); got != "http://127.0.0.1:9999/healthz" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("DLPROXY_HEALTH_URL", "")
	t.Setenv("DLPROXY_ADDR", ":8081")
	if got := healthcheckURL(); got != "http://127.0.0.1:8081/healthz" {
		t.Fatalf("got %q", got)
	}
}
