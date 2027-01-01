package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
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

var ErrConcurrency = errors.New("too many concurrent downloads")

// Options configures the download proxy.
type Options struct {
	AllowPrivateUpstream bool
	AllowedPorts         []int
	RequestTimeout       time.Duration // 0 disables the total deadline for long downloads.
	WriteStallTimeout    time.Duration // Max block per client write; <=0 => 30s default (slow-read guard).
	DialTimeout          time.Duration
	MaxConcurrentPerIP   int
	MaxGlobalConcurrent  int
	MaxBytesPerSec       int64
	UserAgent            string
	ProxyFromEnvironment bool
	Resolver             *net.Resolver
	Logger               *slog.Logger
}

type Streamer struct {
	opts         Options
	client       *http.Client
	resolver     *net.Resolver
	logger       *slog.Logger
	allowedPorts map[int]struct{}
	bytesSent    atomic.Uint64
	aborted      atomic.Uint64
	active       atomic.Int64
	slots        *concurrencyLimiter
	bandwidth    *bandwidthLimiter
	bufPool      sync.Pool
}

// Result reports the response written to the client.
type Result struct {
	Status int
	Bytes  int64
	Err    error
}

func NewStreamer(opts Options) *Streamer {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "dlproxy/1.0"
	}
	if opts.Resolver == nil {
		opts.Resolver = net.DefaultResolver
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.MaxConcurrentPerIP < 0 {
		opts.MaxConcurrentPerIP = 0
	}
	if opts.MaxGlobalConcurrent < 0 {
		opts.MaxGlobalConcurrent = 0
	}
	if opts.MaxBytesPerSec < 0 {
		opts.MaxBytesPerSec = 0
	}
	if opts.RequestTimeout < 0 {
		opts.RequestTimeout = 0
	}
	if opts.WriteStallTimeout <= 0 {
		opts.WriteStallTimeout = 30 * time.Second
	}

	ports := opts.AllowedPorts
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	allowed := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port >= 1 && port <= 65535 {
			allowed[port] = struct{}{}
		}
	}

	s := &Streamer{
		opts:         opts,
		resolver:     opts.Resolver,
		logger:       opts.Logger,
		allowedPorts: allowed,
		slots:        newConcurrencyLimiter(opts.MaxConcurrentPerIP, opts.MaxGlobalConcurrent),
		bandwidth:    newBandwidthLimiter(opts.MaxBytesPerSec),
	}
	s.bufPool.New = func() any {
		buf := make([]byte, bufferSize(opts.MaxBytesPerSec))
		return &buf
	}
	s.client = s.newClient()
	return s
}

func (s *Streamer) newClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   s.opts.DialTimeout,
		KeepAlive: 30 * time.Second,
		Resolver:  s.resolver,
	}
	if !s.opts.AllowPrivateUpstream && !s.opts.ProxyFromEnvironment {
		dialer.ControlContext = s.checkDialAddress
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DisableCompression:    true,
	}
	if s.opts.ProxyFromEnvironment {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: transport,
		Timeout:   s.opts.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if s.opts.AllowPrivateUpstream {
				return nil
			}
			_, err := s.validateTarget(req.Context(), req.URL.String())
			return err
		},
	}
}

func (s *Streamer) BytesSent() uint64 {
	return s.bytesSent.Load()
}

func (s *Streamer) ActiveStreams() int64 {
	return s.active.Load()
}

func (s *Streamer) AbortedStreams() uint64 {
	return s.aborted.Load()
}

func (s *Streamer) LimiterEntries() int {
	return s.bandwidth.size()
}

// ServeDownloadWithClientIP streams targetURL to w, enforcing limits for clientIP.
// Truncated streams abort the connection.
func (s *Streamer) ServeDownloadWithClientIP(w http.ResponseWriter, r *http.Request, targetURL, filename string, clientIP netip.Addr) Result {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		return writeError(w, http.StatusMethodNotAllowed, "method not allowed", nil)
	}

	release, ok := s.slots.acquire(clientIP)
	if !ok {
		w.Header().Set("Retry-After", "1")
		return writeError(w, http.StatusServiceUnavailable, "too many concurrent downloads", ErrConcurrency)
	}
	defer release()

	target, err := s.validateTarget(r.Context(), targetURL)
	if err != nil {
		return writeError(w, statusForError(err), publicError(err), err)
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), nil)
	if err != nil {
		return writeError(w, http.StatusBadRequest, "invalid upstream request", err)
	}
	upReq.Header.Set("User-Agent", s.opts.UserAgent)
	copyRequestHeaders(upReq.Header, r.Header)

	s.active.Add(1)
	defer s.active.Add(-1)

	resp, err := s.client.Do(upReq)
	if err != nil {
		s.logger.Warn("upstream request failed", "error", err)
		return writeError(w, statusForError(err), publicError(err), err)
	}
	defer resp.Body.Close()

	if !relayableStatus(resp.StatusCode) {
		s.logger.Warn("upstream rejected", "status", resp.StatusCode)
		return writeError(w, http.StatusBadGateway, "upstream unavailable", fmt.Errorf("upstream status %d", resp.StatusCode))
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		s.copyResponseHeaders(w.Header(), resp.Header, target, filename)
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Encoding")
		w.Header().Set("Cache-Control", "private, no-store")
		http.Error(w, "requested range not satisfiable", resp.StatusCode)
		return Result{Status: resp.StatusCode}
	}

	s.copyResponseHeaders(w.Header(), resp.Header, target, filename)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(resp.StatusCode)

	if r.Method == http.MethodHead {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
		return Result{Status: resp.StatusCode}
	}

	n, err := s.stream(w, r, resp, clientIP)
	if err != nil {
		s.aborted.Add(1)
		s.logger.Warn("stream aborted", "error", err, "bytes", n)
		panic(http.ErrAbortHandler)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		s.aborted.Add(1)
		s.logger.Warn("upstream body truncated", "want", resp.ContentLength, "got", n)
		panic(http.ErrAbortHandler)
	}
	return Result{Status: resp.StatusCode, Bytes: n}
}

func (s *Streamer) stream(w http.ResponseWriter, r *http.Request, resp *http.Response, clientIP netip.Addr) (int64, error) {
	entry := s.bandwidth.get(clientIP)
	writer := &streamWriter{
		ctx:         r.Context(),
		w:           w,
		entry:       entry,
		lastFlush:   time.Now(),
		flushEvery:  100 * time.Millisecond,
		flushAlways: resp.ContentLength < 0,
		stall:       s.opts.WriteStallTimeout,
	}
	buf := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(buf)
	n, err := io.CopyBuffer(writer, resp.Body, *buf)
	s.bytesSent.Add(uint64(n))
	return n, err
}

type streamWriter struct {
	ctx         context.Context
	w           http.ResponseWriter
	entry       *rateEntry
	lastFlush   time.Time
	flushEvery  time.Duration
	flushAlways bool
	stall       time.Duration
	rc          *http.ResponseController
}

func (s *streamWriter) Write(p []byte) (int, error) {
	if err := s.entry.wait(s.ctx, len(p)); err != nil {
		return 0, err
	}
	// Deadline per chunk so a stalled client is cut off instead of pinning a slot forever.
	if s.stall > 0 {
		if s.rc == nil {
			s.rc = http.NewResponseController(s.w)
		}
		_ = s.rc.SetWriteDeadline(time.Now().Add(s.stall))
	}
	n, err := s.w.Write(p)
	s.entry.touch()
	if err != nil {
		return n, err
	}
	s.maybeFlush()
	return n, nil
}

func (s *streamWriter) maybeFlush() {
	if !s.flushAlways && time.Since(s.lastFlush) < s.flushEvery {
		return
	}
	if s.rc == nil {
		s.rc = http.NewResponseController(s.w)
	}
	_ = s.rc.Flush()
	s.lastFlush = time.Now()
}

func writeError(w http.ResponseWriter, status int, message string, err error) Result {
	http.Error(w, message, status)
	return Result{Status: status, Err: err}
}

func statusForError(err error) int {
	switch {
	case errors.Is(err, ErrBlockedScheme), errors.Is(err, ErrInvalidTarget):
		return http.StatusBadRequest
	case errors.Is(err, ErrPrivateAddress), errors.Is(err, ErrBlockedPort):
		return http.StatusForbidden
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout
	default:
		return http.StatusBadGateway
	}
}

func publicError(err error) string {
	switch {
	case errors.Is(err, ErrBlockedScheme), errors.Is(err, ErrInvalidTarget):
		return "invalid upstream url"
	case errors.Is(err, ErrPrivateAddress), errors.Is(err, ErrBlockedPort):
		return "upstream address is not allowed"
	default:
		return "upstream unavailable"
	}
}

func relayableStatus(code int) bool {
	switch code {
	case http.StatusOK, http.StatusNoContent, http.StatusPartialContent,
		http.StatusNotModified, http.StatusRequestedRangeNotSatisfiable:
		return true
	default:
		return false
	}
}

var forwardRequestHeaders = [...]string{
	"Range", "If-Range", "If-None-Match", "If-Modified-Since",
}

func copyRequestHeaders(dst, src http.Header) {
	for _, key := range forwardRequestHeaders {
		if values := src.Values(key); len(values) > 0 {
			dst[key] = append([]string(nil), values...)
		}
	}
}

var forwardResponseHeaders = [...]string{
	"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges",
	"ETag", "Last-Modified", "Content-Encoding",
}

func (s *Streamer) copyResponseHeaders(dst, src http.Header, target *url.URL, override string) {
	for _, key := range forwardResponseHeaders {
		if values := src.Values(key); len(values) > 0 {
			dst[key] = append([]string(nil), values...)
		}
	}
	if dst.Get("Content-Type") == "" {
		dst.Set("Content-Type", "application/octet-stream")
	}

	name := override
	if name == "" {
		name = filenameFromDisposition(src.Get("Content-Disposition"))
	}
	if name == "" {
		name = path.Base(target.Path)
	}
	if name = sanitizeFilename(name); name != "" {
		dst.Set("Content-Disposition", attachmentDisposition(name))
	}
}

func filenameFromDisposition(value string) string {
	if value == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(value)
	if err != nil {
		return ""
	}
	return params["filename"]
}

func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 0x7f || r == '"' || r == ';' || r == '\\' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return "download.bin"
	}
	if len(name) > 150 {
		ext := path.Ext(name)
		if len(ext) > 16 {
			ext = ""
		}
		name = strings.ToValidUTF8(name[:150-len(ext)], "") + ext
	}
	return name
}

func attachmentDisposition(name string) string {
	fallback := asciiFilename(name)
	if fallback == name {
		return fmt.Sprintf(`attachment; filename="%s"`, fallback)
	}
	encoded := strings.ReplaceAll(url.PathEscape(name), "'", "%27")
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, encoded)
}

func asciiFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' && r != ';' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "download.bin"
	}
	return b.String()
}
