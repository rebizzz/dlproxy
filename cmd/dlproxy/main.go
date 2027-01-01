package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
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

const maxTokenTTL = 30 * 24 * time.Hour

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "dlproxy:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return runServe(ctx, nil, stderr)
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stderr)
	case "mint":
		return runMint(args[1:], stdout, stderr)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr)
	case "version", "--version", "-version":
		_, err := fmt.Fprintln(stdout, "dlproxy", version)
		return err
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: dlproxy <serve|mint|healthcheck|version> [flags]")
}

func runHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("url", healthcheckURL(), "health endpoint to probe")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(*target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", resp.Status)
	}
	_, err = fmt.Fprintln(stdout, "ok")
	return err
}

func healthcheckURL() string {
	if raw := os.Getenv("DLPROXY_HEALTH_URL"); raw != "" {
		return raw
	}
	host, port, err := net.SplitHostPort(envOr("DLPROXY_ADDR", ":8080"))
	if err != nil {
		return "http://127.0.0.1:8080/healthz"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

type serveConfig struct {
	addr                 string
	baseURL              string
	adminToken           string
	ttl                  time.Duration
	maxTTL               time.Duration
	sessionTTL           time.Duration
	requestTimeout       time.Duration
	writeStallTimeout    time.Duration
	dialTimeout          time.Duration
	maxConcurrentPerIP   int
	maxGlobalConcurrent  int
	maxBytesPerSec       int64
	allowPrivateUpstream bool
	proxyFromEnvironment bool
	allowedPorts         []int
	trustedProxies       []netip.Prefix
	trustedCDNProxies    []netip.Prefix
	usageFile            string
	logLevel             string
}

func loadServeConfig(args []string, stderr io.Writer) (serveConfig, error) {
	var cfg serveConfig
	var err error

	if cfg.ttl, err = envDuration("DLPROXY_TTL", 24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.maxTTL, err = envDuration("DLPROXY_MAX_TTL", maxTokenTTL); err != nil {
		return cfg, err
	}
	if cfg.sessionTTL, err = envDuration("DLPROXY_SESSION_TTL", 10*time.Minute); err != nil {
		return cfg, err
	}
	if cfg.requestTimeout, err = envDuration("DLPROXY_REQUEST_TIMEOUT", 0); err != nil {
		return cfg, err
	}
	if cfg.writeStallTimeout, err = envDuration("DLPROXY_WRITE_STALL_TIMEOUT", 30*time.Second); err != nil {
		return cfg, err
	}
	if cfg.dialTimeout, err = envDuration("DLPROXY_DIAL_TIMEOUT", 10*time.Second); err != nil {
		return cfg, err
	}
	if cfg.maxConcurrentPerIP, err = envInt("DLPROXY_MAX_CONCURRENT_PER_IP", 16); err != nil {
		return cfg, err
	}
	if cfg.maxGlobalConcurrent, err = envInt("DLPROXY_MAX_GLOBAL_CONCURRENT", 512); err != nil {
		return cfg, err
	}
	if cfg.maxBytesPerSec, err = envInt64("DLPROXY_MAX_BYTES_PER_SEC", 0); err != nil {
		return cfg, err
	}
	if cfg.allowPrivateUpstream, err = envBool("DLPROXY_ALLOW_PRIVATE_UPSTREAM", false); err != nil {
		return cfg, err
	}
	if cfg.proxyFromEnvironment, err = envBool("DLPROXY_PROXY_FROM_ENV", false); err != nil {
		return cfg, err
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.addr, "addr", envOr("DLPROXY_ADDR", ":8080"), "listen address")
	fs.StringVar(&cfg.baseURL, "base-url", os.Getenv("DLPROXY_BASE_URL"), "public base URL for minted links")
	fs.StringVar(&cfg.adminToken, "admin-token", os.Getenv("DLPROXY_ADMIN_TOKEN"), "bearer token for POST /api/mint")
	fs.DurationVar(&cfg.ttl, "ttl", cfg.ttl, "default token TTL")
	fs.DurationVar(&cfg.maxTTL, "max-ttl", cfg.maxTTL, "maximum token TTL")
	fs.DurationVar(&cfg.sessionTTL, "session-ttl", cfg.sessionTTL, "window for continued range requests")
	fs.BoolVar(&cfg.allowPrivateUpstream, "allow-private-upstream", cfg.allowPrivateUpstream, "allow private and loopback upstream addresses")
	fs.IntVar(&cfg.maxConcurrentPerIP, "max-concurrent-per-ip", cfg.maxConcurrentPerIP, "max concurrent downloads per client IP (0 = unlimited)")
	fs.IntVar(&cfg.maxGlobalConcurrent, "max-global-concurrent", cfg.maxGlobalConcurrent, "max concurrent downloads overall (0 = unlimited)")
	fs.Int64Var(&cfg.maxBytesPerSec, "max-bytes-per-sec", cfg.maxBytesPerSec, "per-client bandwidth limit in bytes/sec (0 = unlimited)")
	allowedPortsRaw := fs.String("allowed-ports", envOr("DLPROXY_ALLOWED_PORTS", "80,443"), "upstream ports allowed when SSRF protection is on")
	trustedRaw := fs.String("trusted-proxies", os.Getenv("DLPROXY_TRUSTED_PROXIES"), "comma-separated CIDRs allowed to set X-Forwarded-For")
	trustedCDNRaw := fs.String("trusted-cdn-proxies", os.Getenv("DLPROXY_TRUSTED_CDN_PROXIES"), "comma-separated CIDRs allowed to set CF-Connecting-* headers")
	fs.BoolVar(&cfg.proxyFromEnvironment, "proxy-from-env", cfg.proxyFromEnvironment, "honor HTTP_PROXY/HTTPS_PROXY for upstream requests")
	fs.StringVar(&cfg.usageFile, "usage-file", os.Getenv("DLPROXY_USAGE_FILE"), "path for persistent max_downloads state (empty = in-memory)")
	fs.DurationVar(&cfg.requestTimeout, "request-timeout", cfg.requestTimeout, "total upstream request timeout (0 = no deadline)")
	fs.DurationVar(&cfg.writeStallTimeout, "write-stall-timeout", cfg.writeStallTimeout, "max time a stalled client write may block before the stream is aborted (<=0 = 30s default)")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", cfg.dialTimeout, "upstream dial timeout")
	fs.StringVar(&cfg.logLevel, "log-level", envOr("DLPROXY_LOG_LEVEL", "info"), "debug, info, warn, or error")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	if cfg.ttl < time.Second || cfg.ttl > cfg.maxTTL {
		return cfg, fmt.Errorf("ttl must be between 1s and %s", cfg.maxTTL)
	}
	if cfg.sessionTTL <= 0 {
		return cfg, errors.New("session-ttl must be positive")
	}
	if cfg.maxConcurrentPerIP < 0 || cfg.maxGlobalConcurrent < 0 || cfg.maxBytesPerSec < 0 {
		return cfg, errors.New("concurrency and bandwidth limits must be non-negative")
	}
	if cfg.requestTimeout < 0 || cfg.dialTimeout < 0 {
		return cfg, errors.New("timeouts must be non-negative")
	}

	if cfg.allowedPorts, err = parsePorts(*allowedPortsRaw); err != nil {
		return cfg, fmt.Errorf("allowed-ports: %w", err)
	}
	if cfg.trustedProxies, err = parseCIDRs(*trustedRaw); err != nil {
		return cfg, fmt.Errorf("trusted-proxies: %w", err)
	}
	if cfg.trustedCDNProxies, err = parseCIDRs(*trustedCDNRaw); err != nil {
		return cfg, fmt.Errorf("trusted-cdn-proxies: %w", err)
	}
	return cfg, nil
}

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	cfg, err := loadServeConfig(args, stderr)
	if err != nil {
		return err
	}

	logger, err := newLogger(cfg.logLevel, stderr)
	if err != nil {
		return err
	}

	keyRing, err := loadKeyRing()
	if err != nil {
		return err
	}
	if cfg.proxyFromEnvironment && !cfg.allowPrivateUpstream {
		logger.Warn("proxy-from-env disables dial-time SSRF checks; target hosts are still resolved before the request")
	}

	streamer := proxy.NewStreamer(proxy.Options{
		AllowPrivateUpstream: cfg.allowPrivateUpstream,
		AllowedPorts:         cfg.allowedPorts,
		RequestTimeout:       cfg.requestTimeout,
		WriteStallTimeout:    cfg.writeStallTimeout,
		DialTimeout:          cfg.dialTimeout,
		MaxConcurrentPerIP:   cfg.maxConcurrentPerIP,
		MaxGlobalConcurrent:  cfg.maxGlobalConcurrent,
		MaxBytesPerSec:       cfg.maxBytesPerSec,
		UserAgent:            "dlproxy/" + version,
		ProxyFromEnvironment: cfg.proxyFromEnvironment,
		Logger:               logger,
	})

	usageStore := server.UsageStore(server.NewMemoryUsageStore(cfg.sessionTTL))
	if cfg.usageFile != "" {
		usageStore, err = server.NewFileUsageStore(cfg.usageFile, cfg.sessionTTL, logger)
		if err != nil {
			return fmt.Errorf("usage-file: %w", err)
		}
	}

	srv, err := server.New(server.Config{
		Keys:              keyRing,
		Streamer:          streamer,
		AdminToken:        cfg.adminToken,
		BaseURL:           cfg.baseURL,
		DefaultTTL:        cfg.ttl,
		MaxTTL:            cfg.maxTTL,
		SessionTTL:        cfg.sessionTTL,
		TrustedProxies:    cfg.trustedProxies,
		TrustedCDNProxies: cfg.trustedCDNProxies,
		UsageStore:        usageStore,
		Logger:            logger,
	})
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              cfg.addr,
		Handler:           srv,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}
	listener, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", listener.Addr().String(), "version", version)
		errCh <- httpServer.Serve(listener)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("shutdown incomplete", "error", err)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runMint(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("url", "", "upstream file URL (required)")
	filename := fs.String("filename", "", "override download filename")
	clientIP := fs.String("ip", "", "bind token to a client IP or CIDR")
	asn := fs.Uint("asn", 0, "bind token to a client ASN")
	maxDownloads := fs.Int("max-downloads", 0, "max download sessions (0 = unlimited)")
	ttl := fs.Duration("ttl", 24*time.Hour, "token lifetime")
	maxTTL := fs.Duration("max-ttl", maxTokenTTL, "maximum token lifetime")
	baseURL := fs.String("base-url", os.Getenv("DLPROXY_BASE_URL"), "public base URL prefix")
	asJSON := fs.Bool("json", false, "emit JSON instead of a bare URL or token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("--url is required")
	}
	if *ttl < time.Second || *ttl > *maxTTL {
		return fmt.Errorf("ttl must be between 1s and %s", *maxTTL)
	}

	keyRing, err := loadKeyRing()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tok, err := keyRing.Seal(token.MintRequest{
		TargetURL:    *target,
		Filename:     *filename,
		ClientIP:     *clientIP,
		ASN:          uint32(*asn),
		MaxDownloads: *maxDownloads,
		TTL:          *ttl,
		Now:          now,
	})
	if err != nil {
		return fmt.Errorf("mint: %w", err)
	}

	url := ""
	if *baseURL != "" {
		url = strings.TrimRight(*baseURL, "/") + "/download/" + tok
	}
	if *asJSON {
		return json.NewEncoder(stdout).Encode(struct {
			Token     string `json:"token"`
			URL       string `json:"url,omitempty"`
			ExpiresAt int64  `json:"expires_at"`
		}{Token: tok, URL: url, ExpiresAt: now.Add(*ttl).Unix()})
	}
	if url != "" {
		_, err = fmt.Fprintln(stdout, url)
		return err
	}
	_, err = fmt.Fprintln(stdout, tok)
	return err
}

func loadKeyRing() (*token.KeyRing, error) {
	activeID, err := envInt("DLPROXY_ACTIVE_KEY_ID", 1)
	if err != nil {
		return nil, err
	}

	if raw := os.Getenv("DLPROXY_KEYS"); raw != "" {
		secrets, err := parseKeys(raw)
		if err != nil {
			return nil, err
		}
		return token.NewKeyRing(activeID, secrets)
	}

	secret := os.Getenv("DLPROXY_SECRET")
	if secret == "" {
		return nil, errors.New("set DLPROXY_SECRET or DLPROXY_KEYS")
	}
	return token.NewKeyRing(activeID, map[int]string{activeID: secret})
}

func parseKeys(raw string) (map[int]string, error) {
	secrets := make(map[int]string)
	for _, entry := range splitKeys(raw) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("empty DLPROXY_KEYS entry")
		}
		idRaw, secret, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("invalid DLPROXY_KEYS entry %q (want id:secret)", entry)
		}
		id, err := strconv.Atoi(strings.TrimSpace(idRaw))
		if err != nil {
			return nil, fmt.Errorf("invalid key id %q: %w", idRaw, err)
		}
		if _, exists := secrets[id]; exists {
			return nil, fmt.Errorf("duplicate key id %d", id)
		}
		secrets[id] = unescapeKey(secret)
	}
	return secrets, nil
}

// splitKeys splits on commas that are not escaped by a backslash.
func splitKeys(raw string) []string {
	var entries []string
	var entry strings.Builder
	escaped := false
	for _, r := range raw {
		switch {
		case escaped:
			entry.WriteRune('\\')
			entry.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ',':
			entries = append(entries, entry.String())
			entry.Reset()
		default:
			entry.WriteRune(r)
		}
	}
	if escaped {
		entry.WriteRune('\\')
	}
	return append(entries, entry.String())
}

func unescapeKey(secret string) string {
	var b strings.Builder
	escaped := false
	for _, r := range secret {
		if escaped {
			if r != ',' && r != '\\' {
				b.WriteRune('\\')
			}
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		b.WriteRune(r)
	}
	if escaped {
		b.WriteRune('\\')
	}
	return b.String()
}

func parseCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, err
		}
		prefix = normalizePrefix(prefix)
		if prefix.Bits() == 0 && prefix.Addr().IsUnspecified() {
			return nil, fmt.Errorf("refusing to trust %s", part)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}

func parsePorts(raw string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, errors.New("at least one port is required")
	}
	return ports, nil
}

func newLogger(raw string, w io.Writer) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(raw)); err != nil {
		return nil, fmt.Errorf("invalid log level %q", raw)
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) (int, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}
	return value, nil
}

func envInt64(key string, fallback int64) (int64, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}
	return value, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}
	return value, nil
}

func envBool(key string, fallback bool) (bool, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s: %w", key, err)
	}
	return value, nil
}
