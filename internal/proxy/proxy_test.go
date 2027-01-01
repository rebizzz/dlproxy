package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func clientAddr(raw string) netip.Addr {
	if raw == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(raw)
}

func TestFullDownloadAndRangeStreaming(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "sample.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})

	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec, req, origin.URL+"/sample.bin", "custom.zip", netip.Addr{})
	if result.Status != http.StatusOK || result.Bytes != int64(len(data)) {
		t.Fatalf("GET status=%d bytes=%d", result.Status, result.Bytes)
	}
	if !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("GET body mismatch (len %d vs %d)", rec.Body.Len(), len(data))
	}
	mediaType, params, err := mime.ParseMediaType(rec.Header().Get("Content-Disposition"))
	if err != nil || mediaType != "attachment" || params["filename"] != "custom.zip" {
		t.Fatalf("unexpected Content-Disposition: %q", rec.Header().Get("Content-Disposition"))
	}

	rangeReq := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rangeReq.Header.Set("Range", "bytes=100-199")
	rangeRec := httptest.NewRecorder()
	result = s.ServeDownloadWithClientIP(rangeRec, rangeReq, origin.URL+"/sample.bin", "", netip.Addr{})
	if result.Status != http.StatusPartialContent {
		t.Fatalf("Range status=%d, want 206", result.Status)
	}
	if !bytes.Equal(rangeRec.Body.Bytes(), data[100:200]) {
		t.Fatalf("Range body mismatch")
	}
	if got := rangeRec.Header().Get("Content-Range"); got != fmt.Sprintf("bytes 100-199/%d", len(data)) {
		t.Fatalf("unexpected Content-Range: %q", got)
	}

	headReq := httptest.NewRequest(http.MethodHead, "/download/tok", nil)
	headRec := httptest.NewRecorder()
	result = s.ServeDownloadWithClientIP(headRec, headReq, origin.URL+"/sample.bin", "", netip.Addr{})
	if result.Status != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d bodyLen=%d", result.Status, headRec.Body.Len())
	}
}

func TestParallelRangeRequests(t *testing.T) {
	data := make([]byte, 64*1024)
	for i := range data {
		data[i] = byte(i % 251)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "big.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeDownloadWithClientIP(w, r, origin.URL+"/big.bin", "", netip.Addr{})
	}))
	defer srv.Close()

	const workers = 8
	chunkSize := len(data) / workers
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := idx * chunkSize
			end := start + chunkSize - 1
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusPartialContent {
				errs <- fmt.Errorf("worker %d: status %d", idx, resp.StatusCode)
				return
			}
			got, _ := io.ReadAll(resp.Body)
			if !bytes.Equal(got, data[start:end+1]) {
				errs <- fmt.Errorf("worker %d: chunk mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if s.BytesSent() != uint64(len(data)) {
		t.Fatalf("BytesSent=%d, want %d", s.BytesSent(), len(data))
	}
}

// A client that opens a download and stops reading must be disconnected after
// WriteStallTimeout instead of pinning a concurrency slot forever.
func TestWriteStallTimeoutAbortsStalledClient(t *testing.T) {
	chunk := make([]byte, 64*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for i := 0; i < 512; i++ { // 32MB, far beyond any client socket buffer
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true, WriteStallTimeout: 300 * time.Millisecond})
	handlerDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		s.ServeDownloadWithClientIP(w, r, origin.URL+"/big.bin", "", clientAddr("127.0.0.1"))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /big.bin HTTP/1.1\r\nHost: stalled\r\n\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Read nothing: the client stalls. dlproxy must abort via the write deadline.

	select {
	case <-handlerDone:
	case <-time.After(8 * time.Second):
		t.Fatal("stalled client was not disconnected: write stall timeout did not fire")
	}
	if s.AbortedStreams() < 1 {
		t.Fatalf("expected an aborted stream, got %d", s.AbortedStreams())
	}
}

func TestSSRFBlockedByDefault(t *testing.T) {
	s := NewStreamer(Options{})
	for _, target := range []string{
		"http://127.0.0.1:8080/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/internal",
		"http://0.1.2.3/local",
		"http://[64:ff9b::7f00:1]/metadata",
		"file:///etc/passwd",
	} {
		req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
		rec := httptest.NewRecorder()
		result := s.ServeDownloadWithClientIP(rec, req, target, "", netip.Addr{})
		if result.Status != http.StatusForbidden && result.Status != http.StatusBadRequest {
			t.Fatalf("target %q: expected 403/400, got %d", target, result.Status)
		}
	}
}

func TestSSRFPolicy(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
		"0.1.2.3", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"192.0.2.1", "198.51.100.1", "203.0.113.1",
		"::1", "fe80::1", "fc00::1", "64:ff9b::7f00:1", "2002:7f00:1::",
		"::ffff:127.0.0.1", "::127.0.0.1", "::ffff:0:7f00:1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", "invalid IP",
	}
	for _, raw := range blocked {
		ip := netip.Addr{}
		if raw != "invalid IP" {
			ip = netip.MustParseAddr(raw)
		}
		if !isBlockedIP(ip) {
			t.Errorf("expected %q to be blocked", raw)
		}
	}
	for _, raw := range []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"} {
		if isBlockedIP(netip.MustParseAddr(raw)) {
			t.Errorf("expected %q to be allowed", raw)
		}
	}
}

func TestValidateTarget(t *testing.T) {
	s := NewStreamer(Options{AllowedPorts: []int{80, 443}})
	tests := []struct {
		target string
		want   error
	}{
		{"http://127.0.0.1/x", ErrPrivateAddress},
		{"http://localhost/x", ErrPrivateAddress},
		{"http://93.184.216.34:6379/x", ErrBlockedPort},
		{"http://93.184.216.34/x", nil},
		{"https://93.184.216.34/x", nil},
		{"ftp://93.184.216.34/x", ErrBlockedScheme},
		{"http://user:pass@93.184.216.34/x", ErrInvalidTarget},
		{"http://[64:ff9b::7f00:1]/x", ErrPrivateAddress},
	}
	for _, tc := range tests {
		_, err := s.validateTarget(context.Background(), tc.target)
		if !errors.Is(err, tc.want) {
			t.Errorf("validateTarget(%q) = %v, want %v", tc.target, err, tc.want)
		}
	}
}

func TestCheckDialAddress(t *testing.T) {
	s := NewStreamer(Options{AllowedPorts: []int{80, 443}})
	ctx := context.Background()
	if err := s.checkDialAddress(ctx, "tcp", "127.0.0.1:80", nil); !errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("loopback: %v", err)
	}
	if err := s.checkDialAddress(ctx, "tcp", "93.184.216.34:6379", nil); !errors.Is(err, ErrBlockedPort) {
		t.Fatalf("port: %v", err)
	}
	if err := s.checkDialAddress(ctx, "tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("allowed: %v", err)
	}
	if err := s.checkDialAddress(ctx, "tcp", "garbage", nil); err == nil {
		t.Fatal("expected malformed address to fail closed")
	}
}

func TestUpstreamErrorIsHidden(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("bucket=secret-origin-bucket"))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})
	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec, req, origin.URL+"/private/file.zip", "", netip.Addr{})
	if result.Status != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", result.Status)
	}
	if body := rec.Body.String(); strings.Contains(body, "secret-origin-bucket") || strings.Contains(body, origin.URL) {
		t.Fatalf("upstream details leaked: %q", body)
	}
}

func TestContentDisposition(t *testing.T) {
	if got := sanitizeFilename(`..\..\etc\passwd`); got != "passwd" {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeFilename(".."); got != "download.bin" {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeFilename(""); got != "download.bin" {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeFilename("bad\";\r\nX-Evil: 1.zip"); strings.ContainsAny(got, "\"\r\n;") {
		t.Fatalf("unsafe filename: %q", got)
	}
	long := sanitizeFilename(strings.Repeat("a", 300) + ".zip")
	if len(long) > 150 || !strings.HasSuffix(long, ".zip") {
		t.Fatalf("long filename not capped: len=%d", len(long))
	}
	disposition := attachmentDisposition("Ünïcode.zip")
	if !strings.Contains(disposition, `filename*=UTF-8''`) {
		t.Fatalf("missing RFC 5987 filename: %q", disposition)
	}
}

func TestMaxConcurrentPerIP(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce, startedOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedOnce.Do(func() { close(started) })
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	defer unblock()

	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxConcurrentPerIP: 1})

	done := make(chan Result, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
		rec := httptest.NewRecorder()
		done <- s.ServeDownloadWithClientIP(rec, req, origin.URL+"/slow", "", clientAddr("198.51.100.10"))
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not start")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec2 := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec2, req2, origin.URL+"/fast", "", clientAddr("198.51.100.10"))
	if result.Status != http.StatusServiceUnavailable {
		t.Fatalf("same IP concurrent request: status=%d, want 503", result.Status)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec3 := httptest.NewRecorder()
	result = s.ServeDownloadWithClientIP(rec3, req3, origin.URL+"/fast", "", clientAddr("203.0.113.5"))
	if result.Status != http.StatusOK {
		t.Fatalf("different IP request: status=%d, want 200", result.Status)
	}

	unblock()
	if result := <-done; result.Status != http.StatusOK {
		t.Fatalf("first request: status=%d, want 200", result.Status)
	}

	req4 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec4 := httptest.NewRecorder()
	result = s.ServeDownloadWithClientIP(rec4, req4, origin.URL+"/fast", "", clientAddr("198.51.100.10"))
	if result.Status != http.StatusOK {
		t.Fatalf("post-release request: status=%d, want 200", result.Status)
	}
}

func TestGlobalConcurrencyLimit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce, startedOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedOnce.Do(func() { close(started) })
		<-release
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	defer unblock()

	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxGlobalConcurrent: 1})
	done := make(chan Result, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
		done <- s.ServeDownloadWithClientIP(httptest.NewRecorder(), req, origin.URL, "", clientAddr("198.51.100.1"))
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not start")
	}

	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	result := s.ServeDownloadWithClientIP(httptest.NewRecorder(), req, origin.URL, "", clientAddr("198.51.100.2"))
	if result.Status != http.StatusServiceUnavailable {
		t.Fatalf("global limit: status=%d, want 503", result.Status)
	}

	unblock()
	<-done
}

func TestMaxBytesPerSecThrottling(t *testing.T) {
	data := bytes.Repeat([]byte("A"), 192*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "throttled.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxBytesPerSec: 256 * 1024})

	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec := httptest.NewRecorder()
	start := time.Now()
	result := s.ServeDownloadWithClientIP(rec, req, origin.URL+"/throttled.bin", "", clientAddr("198.51.100.50"))
	elapsed := time.Since(start)

	if result.Status != http.StatusOK || rec.Body.Len() != len(data) {
		t.Fatalf("status=%d len=%d, want 200 and %d", result.Status, rec.Body.Len(), len(data))
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("expected throttled transfer to take >=350ms, took %v", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("throttled transfer took too long: %v", elapsed)
	}
}

func TestBandwidthLimiterEvictsIdle(t *testing.T) {
	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxBytesPerSec: 1024})
	ip := clientAddr("203.0.113.1")
	s.bandwidth.get(ip)
	if got := s.bandwidth.size(); got != 1 {
		t.Fatalf("size=%d, want 1", got)
	}
	s.bandwidth.sweep(time.Now().Add(limiterIdleTimeout + time.Minute))
	if got := s.bandwidth.size(); got != 0 {
		t.Fatalf("size=%d after sweep, want 0", got)
	}
}

func TestLimitKeySharesIPv6Prefix(t *testing.T) {
	a := limitKey(netip.MustParseAddr("2409:40e5:2042:c643::1"))
	b := limitKey(netip.MustParseAddr("2409:40e5:2042:c643::2"))
	if a != b {
		t.Fatalf("IPv6 /64 neighbours should share a key: %s != %s", a, b)
	}
	if limitKey(netip.MustParseAddr("203.0.113.1")) == limitKey(netip.MustParseAddr("203.0.113.2")) {
		t.Fatal("distinct IPv4 addresses must not share a key")
	}
}

func TestStreamTruncationAborts(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1024")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeDownloadWithClientIP(w, r, origin.URL, "", netip.Addr{})
	}))
	defer proxyServer.Close()

	resp, err := http.Get(proxyServer.URL)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err == nil {
		t.Fatalf("expected a truncated body error, got %q", body)
	}
	if len(body) > 5 {
		t.Fatalf("body=%q, want at most %d bytes", body, 5)
	}
}

func TestThrottlingAtLowRate(t *testing.T) {
	data := bytes.Repeat([]byte("A"), 3*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "slow.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxBytesPerSec: 1024})
	rec := httptest.NewRecorder()
	start := time.Now()
	result := s.ServeDownloadWithClientIP(rec, httptest.NewRequest(http.MethodGet, "/", nil), origin.URL, "", netip.Addr{})
	elapsed := time.Since(start)

	if result.Status != http.StatusOK || rec.Body.Len() != len(data) {
		t.Fatalf("status=%d len=%d", result.Status, rec.Body.Len())
	}
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("3 KiB at 1 KiB/s took %v", elapsed)
	}
}

func TestRequestedRangeNotSatisfiable(t *testing.T) {
	data := bytes.Repeat([]byte("B"), 256)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "small.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Range", "bytes=1024-2048")
	rec := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec, req, origin.URL, "", netip.Addr{})
	if result.Status != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("status=%d, want 416", result.Status)
	}
	if strings.Contains(rec.Body.String(), "invalid range") {
		t.Fatalf("upstream body leaked: %q", rec.Body.String())
	}
}

func TestRangeNotSatisfiableHidesUpstreamErrorBody(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Range", "bytes */256")
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		_, _ = io.WriteString(w, "<Error><Bucket>secret-origin-bucket</Bucket></Error>")
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Range", "bytes=1024-2048")
	rec := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec, req, origin.URL, "", netip.Addr{})
	if result.Status != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("status=%d, want 416", result.Status)
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret-origin-bucket") || strings.Contains(body, "Error") {
		t.Fatalf("upstream body leaked: %q", body)
	}
	if got := rec.Header().Get("Content-Range"); got != "bytes */256" {
		t.Fatalf("Content-Range = %q, want bytes */256", got)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control = %q, want private, no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", got)
	}
}

func TestConcurrencySlotReleasedOnFailure(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true, MaxConcurrentPerIP: 1})
	ip := clientAddr("198.51.100.20")

	for range 2 {
		rec := httptest.NewRecorder()
		result := s.ServeDownloadWithClientIP(rec, httptest.NewRequest(http.MethodGet, "/", nil), origin.URL, "", ip)
		if result.Status != http.StatusBadGateway {
			t.Fatalf("failing origin: status=%d, want 502", result.Status)
		}
	}

	failing.Store(false)
	rec := httptest.NewRecorder()
	if result := s.ServeDownloadWithClientIP(rec, httptest.NewRequest(http.MethodGet, "/", nil), origin.URL, "", ip); result.Status != http.StatusOK {
		t.Fatalf("slot was not released: status=%d", result.Status)
	}
}

func TestRedirectToPrivateAddressIsBlocked(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/secret", http.StatusFound)
	}))
	defer origin.Close()

	s := NewStreamer(Options{})
	rec := httptest.NewRecorder()
	result := s.ServeDownloadWithClientIP(rec, httptest.NewRequest(http.MethodGet, "/", nil), origin.URL, "", netip.Addr{})
	if result.Status != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", result.Status)
	}
	if body := rec.Body.String(); strings.Contains(body, "127.0.0.1") {
		t.Fatalf("target leaked: %q", body)
	}
}
