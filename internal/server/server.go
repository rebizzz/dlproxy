package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/rebizzz/dlproxy/internal/clientip"
	"github.com/rebizzz/dlproxy/internal/proxy"
	"github.com/rebizzz/dlproxy/internal/token"
)

const (
	reasonExpired = iota
	reasonIPMismatch
	reasonASNMismatch
	reasonInvalid
	reasonLimit
	reasonConcurrency
	reasonSSRF
	reasonUpstream
	reasonCount
)

var reasonNames = [reasonCount]string{
	"expired",
	"ip_mismatch",
	"asn_mismatch",
	"invalid",
	"limit",
	"concurrency",
	"ssrf",
	"upstream",
}

type Config struct {
	Keys              *token.KeyRing
	Streamer          *proxy.Streamer
	UsageStore        UsageStore
	ASNLookup         func(netip.Addr) uint32
	AdminToken        string
	BaseURL           string
	DefaultTTL        time.Duration
	MaxTTL            time.Duration
	SessionTTL        time.Duration
	TrustedProxies    []netip.Prefix
	TrustedCDNProxies []netip.Prefix
	MintLimiter       *rate.Limiter
	Now               func() time.Time
	Logger            *slog.Logger
}

type Server struct {
	cfg         Config
	mux         *http.ServeMux
	logger      *slog.Logger
	mintLimiter *rate.Limiter
	metrics     metrics
}

type metrics struct {
	downloads  atomic.Uint64
	mints      atomic.Uint64
	rejections [reasonCount]atomic.Uint64
}

func New(cfg Config) (*Server, error) {
	if cfg.Keys == nil {
		return nil, errors.New("server: Keys is required")
	}
	if cfg.Streamer == nil {
		return nil, errors.New("server: Streamer is required")
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 24 * time.Hour
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = 30 * 24 * time.Hour
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		return nil, errors.New("server: DefaultTTL exceeds MaxTTL")
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 10 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.UsageStore == nil {
		cfg.UsageStore = NewMemoryUsageStore(cfg.SessionTTL)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.MintLimiter == nil {
		cfg.MintLimiter = rate.NewLimiter(10, 20)
	}

	s := &Server{
		cfg:         cfg,
		mux:         http.NewServeMux(),
		logger:      cfg.Logger,
		mintLimiter: cfg.MintLimiter,
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /api/mint", s.handleMint)
	s.mux.HandleFunc("GET /download/{token}", s.handleDownload)
	s.mux.HandleFunc("HEAD /download/{token}", s.handleDownload)
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# TYPE dlproxy_downloads_total counter\ndlproxy_downloads_total %d\n", s.metrics.downloads.Load())
	fmt.Fprintf(w, "# TYPE dlproxy_mints_total counter\ndlproxy_mints_total %d\n", s.metrics.mints.Load())
	fmt.Fprintf(w, "# TYPE dlproxy_rejections_total counter\n")
	for i, reason := range reasonNames {
		fmt.Fprintf(w, "dlproxy_rejections_total{reason=%q} %d\n", reason, s.metrics.rejections[i].Load())
	}
	fmt.Fprintf(w, "# TYPE dlproxy_bytes_sent_total counter\ndlproxy_bytes_sent_total %d\n", s.cfg.Streamer.BytesSent())
	fmt.Fprintf(w, "# TYPE dlproxy_stream_aborts_total counter\ndlproxy_stream_aborts_total %d\n", s.cfg.Streamer.AbortedStreams())
	fmt.Fprintf(w, "# TYPE dlproxy_active_streams gauge\ndlproxy_active_streams %d\n", s.cfg.Streamer.ActiveStreams())
	fmt.Fprintf(w, "# TYPE dlproxy_rate_limiters gauge\ndlproxy_rate_limiters %d\n", s.cfg.Streamer.LimiterEntries())
}

type mintPayload struct {
	URL          string `json:"url"`
	Filename     string `json:"filename,omitempty"`
	ClientIP     string `json:"client_ip,omitempty"`
	ASN          uint32 `json:"asn,omitempty"`
	MaxDownloads int    `json:"max_downloads,omitempty"`
	TTLSeconds   *int64 `json:"ttl_seconds,omitempty"`
}

type mintResponse struct {
	Token     string `json:"token"`
	URL       string `json:"url,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Server) handleMint(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AdminToken == "" {
		writeJSONError(w, http.StatusForbidden, "mint endpoint disabled")
		return
	}
	if !s.authorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.mintLimiter.Allow() {
		writeJSONError(w, http.StatusTooManyRequests, "too many mint requests")
		return
	}

	var body mintPayload
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := ensureEOF(decoder); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	ttl := s.cfg.DefaultTTL
	if body.TTLSeconds != nil {
		if *body.TTLSeconds <= 0 {
			writeJSONError(w, http.StatusBadRequest, "ttl_seconds must be positive")
			return
		}
		if *body.TTLSeconds > int64(s.cfg.MaxTTL/time.Second) {
			writeJSONError(w, http.StatusBadRequest, "ttl exceeds maximum")
			return
		}
		ttl = time.Duration(*body.TTLSeconds) * time.Second
	}
	if ttl > s.cfg.MaxTTL {
		writeJSONError(w, http.StatusBadRequest, "ttl exceeds maximum")
		return
	}

	now := s.cfg.Now()
	tok, err := s.cfg.Keys.Seal(token.MintRequest{
		TargetURL:    body.URL,
		Filename:     body.Filename,
		ClientIP:     body.ClientIP,
		ASN:          body.ASN,
		MaxDownloads: body.MaxDownloads,
		TTL:          ttl,
		Now:          now,
	})
	if err != nil {
		if isInvalidMint(err) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("mint failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "mint failed")
		return
	}

	s.metrics.mints.Add(1)
	clientIP := clientip.FromRequest(r, s.cfg.TrustedProxies, s.cfg.TrustedCDNProxies)
	if body.ASN != 0 && s.cfg.ASNLookup == nil && len(s.cfg.TrustedCDNProxies) == 0 {
		s.logger.Warn("ASN-bound token minted without an ASN source", "asn", body.ASN)
	}
	s.logger.Info("token minted",
		"target_host", hostOnly(body.URL),
		"client_ip", clientIP.String(),
		"remote", r.RemoteAddr,
		"ttl", ttl.String(),
		"max_downloads", body.MaxDownloads,
	)

	resp := mintResponse{Token: tok, ExpiresAt: now.Add(ttl).Unix()}
	if s.cfg.BaseURL != "" {
		resp.URL = strings.TrimRight(s.cfg.BaseURL, "/") + "/download/" + tok
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	s.metrics.downloads.Add(1)
	now := s.cfg.Now()
	clientIP := clientip.FromRequest(r, s.cfg.TrustedProxies, s.cfg.TrustedCDNProxies)
	clientASN := s.resolveClientASN(r, clientIP)

	verified, err := s.cfg.Keys.OpenWithASN(r.PathValue("token"), clientIP, clientASN, now)
	if err != nil {
		reason := reasonForTokenError(err)
		s.metrics.rejections[reason].Add(1)
		s.logger.Warn("download rejected",
			"reason", reasonNames[reason],
			"client_ip", clientIP.String(),
			"error", err,
		)
		http.Error(w, tokenErrorMessage(err), tokenStatus(err))
		return
	}

	lease := Lease(noopLease{})
	if verified.MaxDownloads > 0 && r.Method == http.MethodGet {
		var ok bool
		lease, ok = s.cfg.UsageStore.Reserve(DownloadRequest{
			ID:        verified.ID,
			Max:       verified.MaxDownloads,
			ExpiresAt: verified.ExpiresAt,
			Now:       now,
			Range:     r.Header.Get("Range") != "",
		})
		if !ok {
			s.metrics.rejections[reasonLimit].Add(1)
			s.logger.Warn("download limit reached", "token_id", verified.ID, "client_ip", clientIP.String())
			http.Error(w, "download limit reached", http.StatusGone)
			return
		}
	}

	committed := false
	defer func() {
		if !committed {
			lease.Release()
		}
	}()

	result := s.cfg.Streamer.ServeDownloadWithClientIP(w, r, verified.TargetURL, verified.Filename, clientIP)
	if result.Status >= 200 && result.Status < 300 {
		lease.Commit()
		committed = true
		s.logger.Debug("download complete",
			"token_id", verified.ID,
			"client_ip", clientIP.String(),
			"bytes", result.Bytes,
		)
		return
	}

	if reason := reasonForResult(result); reason >= 0 {
		s.metrics.rejections[reason].Add(1)
	}
	s.logger.Warn("download failed",
		"token_id", verified.ID,
		"client_ip", clientIP.String(),
		"status", result.Status,
		"error", result.Err,
	)
}

func (s *Server) resolveClientASN(r *http.Request, clientIP netip.Addr) uint32 {
	if s.cfg.ASNLookup != nil {
		return s.cfg.ASNLookup(clientIP)
	}
	peer := clientip.Parse(r.RemoteAddr)
	if !clientip.IsTrusted(peer, s.cfg.TrustedCDNProxies) {
		return 0
	}
	raw := strings.TrimSpace(r.Header.Get("CF-Connecting-ASN"))
	raw = strings.TrimPrefix(strings.ToUpper(raw), "AS")
	asn, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(asn)
}

func (s *Server) authorized(r *http.Request) bool {
	scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	expected := sha256.Sum256([]byte(s.cfg.AdminToken))
	actual := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
}

func reasonForTokenError(err error) int {
	switch {
	case errors.Is(err, token.ErrExpired):
		return reasonExpired
	case errors.Is(err, token.ErrIPMismatch):
		return reasonIPMismatch
	case errors.Is(err, token.ErrASNMismatch):
		return reasonASNMismatch
	default:
		return reasonInvalid
	}
}

func reasonForResult(result proxy.Result) int {
	switch {
	case result.Status == http.StatusServiceUnavailable:
		return reasonConcurrency
	case errors.Is(result.Err, proxy.ErrPrivateAddress), errors.Is(result.Err, proxy.ErrBlockedPort):
		return reasonSSRF
	case result.Status >= 500:
		return reasonUpstream
	default:
		return -1
	}
}

func tokenStatus(err error) int {
	if errors.Is(err, token.ErrExpired) {
		return http.StatusGone
	}
	return http.StatusForbidden
}

func tokenErrorMessage(err error) string {
	switch {
	case errors.Is(err, token.ErrExpired):
		return "link expired"
	case errors.Is(err, token.ErrIPMismatch):
		return "client ip mismatch"
	case errors.Is(err, token.ErrASNMismatch):
		return "client asn mismatch"
	default:
		return "invalid download token"
	}
}

func isInvalidMint(err error) bool {
	return errors.Is(err, token.ErrInvalidTarget) ||
		errors.Is(err, token.ErrTokenTooLong) ||
		errors.Is(err, token.ErrInvalidTTL) ||
		errors.Is(err, token.ErrInvalidMaxDownloads) ||
		errors.Is(err, token.ErrInvalidClientIP)
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing json")
	}
	return nil
}

func hostOnly(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
