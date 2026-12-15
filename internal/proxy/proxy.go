package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrBlockedScheme  = errors.New("upstream scheme must be http or https")
	ErrPrivateAddress = errors.New("upstream address resolves to private or loopback range")
)

// Options configures the streaming download proxy.
type Options struct {
	AllowPrivateUpstream bool
	RequestTimeout       time.Duration
	DialTimeout          time.Duration
	MaxConcurrentPerIP   int
	MaxBytesPerSec       int64
	UserAgent            string
	Client               *http.Client // Optional custom client for tests
}

// Streamer proxies validated download URLs with full Range/206 support.
type Streamer struct {
	opts       Options
	client     *http.Client
	bytesSent  atomic.Uint64
	active     atomic.Int64
	ipMu       sync.Mutex
	ipActive   map[netip.Addr]int
	ipRateMu   sync.Mutex
	ipLimiters map[netip.Addr]*rateBucket
}

// NewStreamer constructs a Streamer with safe defaults.
func NewStreamer(opts Options) *Streamer {
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 0 // No total timeout on multi-GB streams; rely on dial + response header timeouts.
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "dlproxy/1.0"
	}

	client := opts.Client
	if client == nil {
		dialer := &net.Dialer{
			Timeout:   opts.DialTimeout,
			KeepAlive: 30 * time.Second,
		}
		tr := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if !opts.AllowPrivateUpstream {
					if err := checkAddrAllowed(ctx, addr); err != nil {
						return nil, err
					}
				}
				return dialer.DialContext(ctx, network, addr)
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			DisableCompression:    true,
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   opts.RequestTimeout,
		}
	}

	return &Streamer{
		opts:       opts,
		client:     client,
		ipActive:   make(map[netip.Addr]int),
		ipLimiters: make(map[netip.Addr]*rateBucket),
	}
}

// BytesSent returns total streamed payload bytes.
func (s *Streamer) BytesSent() uint64 {
	return s.bytesSent.Load()
}

// ActiveStreams returns the number of in-flight upstream streams.
func (s *Streamer) ActiveStreams() int64 {
	return s.active.Load()
}

// ServeDownload streams targetURL to w, preserving Range requests and 206 responses.
func (s *Streamer) ServeDownload(w http.ResponseWriter, r *http.Request, targetURL, filenameOverride string) {
	s.ServeDownloadWithClientIP(w, r, targetURL, filenameOverride, peerIPFromRequest(r))
}

// ServeDownloadWithClientIP streams targetURL to w while enforcing per-IP
// concurrency limits against the resolved clientIP.
func (s *Streamer) ServeDownloadWithClientIP(w http.ResponseWriter, r *http.Request, targetURL, filenameOverride string, clientIP netip.Addr) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		http.Error(w, ErrBlockedScheme.Error(), http.StatusBadRequest)
		return
	}

	if !s.opts.AllowPrivateUpstream {
		if err := checkURLHostAllowed(r.Context(), parsed); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}

	if release, ok := s.acquireIPSlot(clientIP); !ok {
		http.Error(w, "too many concurrent downloads", http.StatusTooManyRequests)
		return
	} else if release != nil {
		defer release()
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, parsed.String(), nil)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadGateway)
		return
	}
	upReq.Header.Set("User-Agent", s.opts.UserAgent)

	// Forward range & conditional headers for aria2c / curl resume support.
	for _, h := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
		if v := r.Header.Get(h); v != "" {
			upReq.Header.Set(h, v)
		}
	}

	s.active.Add(1)
	defer s.active.Add(-1)

	resp, err := s.client.Do(upReq)
	if err != nil {
		if errors.Is(err, ErrPrivateAddress) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaderIfPresent(w.Header(), resp.Header, "Content-Type")
	copyHeaderIfPresent(w.Header(), resp.Header, "Content-Length")
	copyHeaderIfPresent(w.Header(), resp.Header, "Content-Range")
	copyHeaderIfPresent(w.Header(), resp.Header, "Accept-Ranges")
	copyHeaderIfPresent(w.Header(), resp.Header, "ETag")
	copyHeaderIfPresent(w.Header(), resp.Header, "Last-Modified")

	if filenameOverride != "" {
		safeName := sanitizeFilename(filenameOverride)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	} else {
		copyHeaderIfPresent(w.Header(), resp.Header, "Content-Disposition")
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}

	buf := make([]byte, 64*1024)
	flusher, canFlush := w.(http.Flusher)
	bucket := s.getIPRateLimiter(clientIP)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			written, writeErr := w.Write(buf[:n])
			s.bytesSent.Add(uint64(written))
			if writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
			if bucket != nil {
				if err := bucket.wait(r.Context(), written); err != nil {
					return
				}
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				return
			}
			break
		}
	}
}

func (s *Streamer) acquireIPSlot(ip netip.Addr) (func(), bool) {
	if s.opts.MaxConcurrentPerIP <= 0 || !ip.IsValid() {
		return nil, true
	}
	ip = ip.Unmap()
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if s.ipActive[ip] >= s.opts.MaxConcurrentPerIP {
		return nil, false
	}
	s.ipActive[ip]++
	return func() {
		s.ipMu.Lock()
		defer s.ipMu.Unlock()
		if s.ipActive[ip] <= 1 {
			delete(s.ipActive, ip)
		} else {
			s.ipActive[ip]--
		}
	}, true
}

type rateBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func (s *Streamer) getIPRateLimiter(ip netip.Addr) *rateBucket {
	if s.opts.MaxBytesPerSec <= 0 || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	s.ipRateMu.Lock()
	defer s.ipRateMu.Unlock()
	if b, ok := s.ipLimiters[ip]; ok {
		return b
	}
	rate := float64(s.opts.MaxBytesPerSec)
	const burst = float64(64 * 1024)
	b := &rateBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
	s.ipLimiters[ip] = b
	return b
}

func (b *rateBucket) wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	b.mu.Lock()
	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	b.tokens -= float64(n)
	var waitDur time.Duration
	if b.tokens < 0 {
		waitDur = time.Duration((-b.tokens / b.rate) * float64(time.Second))
	}
	b.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func peerIPFromRequest(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func copyHeaderIfPresent(dst, src http.Header, key string) {
	if v := src.Get(key); v != "" {
		dst.Set(key, v)
	}
}

func sanitizeFilename(name string) string {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	base = strings.Map(func(r rune) rune {
		if r < 32 || r == '"' || r == ';' {
			return -1
		}
		return r
	}, base)
	if base == "" || base == "." || base == "/" {
		return "download.bin"
	}
	return base
}

func checkURLHostAllowed(ctx context.Context, u *url.URL) error {
	host := u.Hostname()
	if host == "" {
		return ErrPrivateAddress
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedIP(ip) {
			return ErrPrivateAddress
		}
		return nil
	}
	return checkHostAllowed(ctx, host)
}

func checkAddrAllowed(ctx context.Context, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedIP(ip) {
			return ErrPrivateAddress
		}
		return nil
	}
	return checkHostAllowed(ctx, host)
}

func checkHostAllowed(ctx context.Context, host string) error {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return ErrPrivateAddress
		}
	}
	return nil
}

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

func isBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
