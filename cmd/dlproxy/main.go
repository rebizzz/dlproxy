package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rebizzz/dlproxy/internal/proxy"
	"github.com/rebizzz/dlproxy/internal/server"
	"github.com/rebizzz/dlproxy/internal/token"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mint" {
		runMint(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("dlproxy", version)
		return
	}
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	runServe(args)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", envOr("DLPROXY_ADDR", ":8080"), "listen address")
	baseURL := fs.String("base-url", os.Getenv("DLPROXY_BASE_URL"), "public base URL for minted links")
	adminToken := fs.String("admin-token", os.Getenv("DLPROXY_ADMIN_TOKEN"), "bearer token for POST /api/mint")
	ttl := fs.Duration("ttl", 24*time.Hour, "default link TTL")
	allowPrivate := fs.Bool("allow-private-upstream", os.Getenv("DLPROXY_ALLOW_PRIVATE_UPSTREAM") == "true", "allow loopback/private upstream IPs")
	maxConcurrent := fs.Int("max-concurrent-per-ip", envIntOr("DLPROXY_MAX_CONCURRENT_PER_IP", 0), "max concurrent downloads per client IP (0 = unlimited)")
	maxBytesPerSec := fs.Int64("max-bytes-per-sec", envInt64Or("DLPROXY_MAX_BYTES_PER_SEC", 0), "max bandwidth per client IP in bytes/sec (0 = unlimited)")
	trustedRaw := fs.String("trusted-proxies", os.Getenv("DLPROXY_TRUSTED_PROXIES"), "comma-separated CIDRs allowed to set X-Forwarded-For / CF-Connecting-IP")
	_ = fs.Parse(args)

	kr, err := loadKeyRing()
	if err != nil {
		log.Fatalf("key config error: %v", err)
	}

	trusted, err := parseCIDRs(*trustedRaw)
	if err != nil {
		log.Fatalf("trusted-proxies error: %v", err)
	}

	streamer := proxy.NewStreamer(proxy.Options{
		AllowPrivateUpstream: *allowPrivate,
		MaxConcurrentPerIP:   *maxConcurrent,
		MaxBytesPerSec:       *maxBytesPerSec,
	})
	srv := server.New(server.Config{
		Keys:           kr,
		Streamer:       streamer,
		AdminToken:     *adminToken,
		BaseURL:        *baseURL,
		DefaultTTL:     *ttl,
		TrustedProxies: trusted,
	})

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("dlproxy %s listening on %s", version, *addr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen failed: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

func runMint(args []string) {
	fs := flag.NewFlagSet("mint", flag.ExitOnError)
	target := fs.String("url", "", "upstream file URL (required)")
	filename := fs.String("filename", "", "override Content-Disposition filename")
	clientIP := fs.String("ip", "", "bind token to client IP or CIDR")
	asn := fs.Uint("asn", 0, "bind token to client ASN")
	maxDownloads := fs.Int("max-downloads", 0, "max GET downloads allowed (0 = unlimited)")
	ttl := fs.Duration("ttl", 24*time.Hour, "token lifetime")
	baseURL := fs.String("base-url", os.Getenv("DLPROXY_BASE_URL"), "optional base URL prefix")
	_ = fs.Parse(args)

	if *target == "" {
		log.Fatal("--url is required")
	}
	kr, err := loadKeyRing()
	if err != nil {
		log.Fatalf("key config error: %v", err)
	}
	tok, err := kr.Seal(token.MintRequest{
		TargetURL:    *target,
		Filename:     *filename,
		ClientIP:     *clientIP,
		ASN:          uint32(*asn),
		MaxDownloads: *maxDownloads,
		TTL:          *ttl,
	})
	if err != nil {
		log.Fatalf("mint failed: %v", err)
	}
	if *baseURL != "" {
		fmt.Printf("%s/download/%s\n", strings.TrimRight(*baseURL, "/"), tok)
		return
	}
	fmt.Println(tok)
}

func loadKeyRing() (*token.KeyRing, error) {
	activeID := 1
	if v := os.Getenv("DLPROXY_ACTIVE_KEY_ID"); v != "" {
		id, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid DLPROXY_ACTIVE_KEY_ID: %w", err)
		}
		activeID = id
	}

	if keysEnv := os.Getenv("DLPROXY_KEYS"); keysEnv != "" {
		secrets := make(map[int]string)
		for _, pair := range strings.Split(keysEnv, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), ":")
			if !ok {
				return nil, fmt.Errorf("invalid DLPROXY_KEYS entry %q (want id:secret)", pair)
			}
			id, err := strconv.Atoi(strings.TrimSpace(k))
			if err != nil {
				return nil, fmt.Errorf("invalid key id %q: %w", k, err)
			}
			secrets[id] = strings.TrimSpace(v)
		}
		return token.NewKeyRing(activeID, secrets)
	}

	secret := os.Getenv("DLPROXY_SECRET")
	if secret == "" {
		return nil, errors.New("set DLPROXY_SECRET or DLPROXY_KEYS")
	}
	return token.NewKeyRing(activeID, map[int]string{activeID: secret})
}

func parseCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			log.Fatalf("invalid %s: %v", key, err)
		}
		return n
	}
	return fallback
}

func envInt64Or(key string, fallback int64) int64 {
	if v := os.Getenv(key); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			log.Fatalf("invalid %s: %v", key, err)
		}
		return n
	}
	return fallback
}
