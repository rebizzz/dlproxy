package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rebizzz/dlproxy/internal/proxy"
	"github.com/rebizzz/dlproxy/internal/token"
)

// UsageStore tracks download counts for max-download-limited tokens.
type UsageStore interface {
	Allow(id string, max int, expiresAt, now time.Time) bool
}

type usageEntry struct {
	count     int
	expiresAt time.Time
}

// MemoryUsageStore is a thread-safe in-memory UsageStore with lazy expiry pruning.
type MemoryUsageStore struct {
	mu      sync.Mutex
	entries map[string]usageEntry
}

// NewMemoryUsageStore creates an empty MemoryUsageStore.
func NewMemoryUsageStore() *MemoryUsageStore {
	return &MemoryUsageStore{entries: make(map[string]usageEntry)}
}

// Allow increments the usage counter for id if under max and not expired.
func (m *MemoryUsageStore) Allow(id string, max int, expiresAt, now time.Time) bool {
	if max <= 0 || id == "" {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.entries) > 1024 {
		for k, v := range m.entries {
			if !v.expiresAt.IsZero() && now.After(v.expiresAt) {
				delete(m.entries, k)
			}
		}
	}

	e := m.entries[id]
	if e.count >= max {
		return false
	}
	e.count++
	e.expiresAt = expiresAt
	m.entries[id] = e
	return true
}

// Config holds HTTP server settings.
type Config struct {
	Keys           *token.KeyRing
	Streamer       *proxy.Streamer
	UsageStore     UsageStore
	ASNLookup      func(netip.Addr) uint32
	AdminToken     string
	BaseURL        string
	DefaultTTL     time.Duration
	TrustedProxies []netip.Prefix
	Now            func() time.Time
}

// Server exposes download, minting, health, and metrics endpoints.
type Server struct {
	cfg       Config
	mux       *http.ServeMux
	reqTotal  atomic.Uint64
	errTotal  atomic.Uint64
}

// New constructs a Server with all routes registered.
func New(cfg Config) *Server {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.UsageStore == nil {
		cfg.UsageStore = NewMemoryUsageStore()
	}
	s := &Server{
		cfg: cfg,
		mux: http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /api/mint", s.handleMint)
	s.mux.HandleFunc("GET /download/{token}", s.handleDownload)
	s.mux.HandleFunc("HEAD /download/{token}", s.handleDownload)
	return s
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
	fmt.Fprintf(w, "# TYPE dlproxy_requests_total counter\ndlproxy_requests_total %d\n", s.reqTotal.Load())
	fmt.Fprintf(w, "# TYPE dlproxy_errors_total counter\ndlproxy_errors_total %d\n", s.errTotal.Load())
	fmt.Fprintf(w, "# TYPE dlproxy_bytes_sent_total counter\ndlproxy_bytes_sent_total %d\n", s.cfg.Streamer.BytesSent())
	fmt.Fprintf(w, "# TYPE dlproxy_active_streams gauge\ndlproxy_active_streams %d\n", s.cfg.Streamer.ActiveStreams())
}

type mintPayload struct {
	URL          string `json:"url"`
	Filename     string `json:"filename,omitempty"`
	ClientIP     string `json:"client_ip,omitempty"`
	ASN          uint32 `json:"asn,omitempty"`
	MaxDownloads int    `json:"max_downloads,omitempty"`
	TTLSeconds   int64  `json:"ttl_seconds,omitempty"`
}

type mintResponse struct {
	Token     string `json:"token"`
	URL       string `json:"url,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Server) handleMint(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AdminToken == "" {
		http.Error(w, "mint endpoint disabled", http.StatusForbidden)
		return
	}
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if auth == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(auth), []byte(s.cfg.AdminToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var body mintPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}

	ttl := s.cfg.DefaultTTL
	if body.TTLSeconds > 0 {
		ttl = time.Duration(body.TTLSeconds) * time.Second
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
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	resp := mintResponse{
		Token:     tok,
		ExpiresAt: now.Add(ttl).Unix(),
	}
	if s.cfg.BaseURL != "" {
		resp.URL = strings.TrimRight(s.cfg.BaseURL, "/") + "/download/" + tok
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	s.reqTotal.Add(1)
	rawTok := r.PathValue("token")
	now := s.cfg.Now()
	clientIP := ExtractClientIP(r, s.cfg.TrustedProxies)
	clientASN := s.resolveClientASN(r, clientIP)

	verified, err := s.cfg.Keys.OpenWithASN(rawTok, clientIP, clientASN, now)
	if err != nil {
		s.errTotal.Add(1)
		switch {
		case errors.Is(err, token.ErrExpired):
			http.Error(w, "link expired", http.StatusGone)
		case errors.Is(err, token.ErrIPMismatch):
			http.Error(w, "client ip mismatch", http.StatusForbidden)
		case errors.Is(err, token.ErrASNMismatch):
			http.Error(w, "client asn mismatch", http.StatusForbidden)
		default:
			http.Error(w, "invalid download token", http.StatusForbidden)
		}
		return
	}

	if verified.MaxDownloads > 0 && r.Method == http.MethodGet {
		if !s.cfg.UsageStore.Allow(verified.ID, verified.MaxDownloads, verified.ExpiresAt, now) {
			s.errTotal.Add(1)
			http.Error(w, "download limit reached", http.StatusGone)
			return
		}
	}

	s.cfg.Streamer.ServeDownloadWithClientIP(w, r, verified.TargetURL, verified.Filename, clientIP)
}

func (s *Server) resolveClientASN(r *http.Request, clientIP netip.Addr) uint32 {
	if s.cfg.ASNLookup != nil {
		return s.cfg.ASNLookup(clientIP)
	}
	peerIP := peerIPFromAddr(r.RemoteAddr)
	if isTrustedPeer(peerIP, s.cfg.TrustedProxies) {
		for _, hdr := range []string{"CF-Connecting-ASN", "X-Client-ASN"} {
			if raw := strings.TrimSpace(r.Header.Get(hdr)); raw != "" {
				raw = strings.TrimPrefix(strings.ToUpper(raw), "AS")
				if asn, err := strconv.ParseUint(raw, 10, 32); err == nil {
					return uint32(asn)
				}
			}
		}
	}
	return 0
}

func peerIPFromAddr(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// ExtractClientIP resolves the client IP, trusting forwarding headers only when
// the immediate peer IP belongs to trustedProxies.
func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peerIP, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peerIP = peerIP.Unmap()

	if isTrustedPeer(peerIP, trustedProxies) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if addr, err := netip.ParseAddr(cf); err == nil {
				return addr.Unmap()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if addr, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
				return addr.Unmap()
			}
		}
	}
	return peerIP
}

func isTrustedPeer(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
