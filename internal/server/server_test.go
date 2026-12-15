package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rebizzz/dlproxy/internal/clientip"
	"github.com/rebizzz/dlproxy/internal/proxy"
	"github.com/rebizzz/dlproxy/internal/token"
)

func newTestServer(t *testing.T, trusted, trustedCDN []netip.Prefix) *Server {
	t.Helper()
	kr, err := token.NewKeyRing(1, map[int]string{1: "test-master-secret"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		Keys:              kr,
		Streamer:          proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true}),
		AdminToken:        "admin-secret",
		BaseURL:           "https://dl.example.com",
		DefaultTTL:        time.Hour,
		TrustedProxies:    trusted,
		TrustedCDNProxies: trustedCDN,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestMintAndDownloadEndToEnd(t *testing.T) {
	payload := []byte("hello-streamed-archive-content")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "pack.zip", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer origin.Close()

	srv := newTestServer(t, nil, nil)

	unauthReq := httptest.NewRequest(http.MethodPost, "/api/mint", strings.NewReader(`{"url":"`+origin.URL+`"}`))
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}

	mintBody := `{"url":"` + origin.URL + `/pack.zip","filename":"game.zip","client_ip":"198.51.100.0/24"}`
	mintReq := httptest.NewRequest(http.MethodPost, "/api/mint", strings.NewReader(mintBody))
	mintReq.Header.Set("Authorization", "Bearer admin-secret")
	mintRec := httptest.NewRecorder()
	srv.ServeHTTP(mintRec, mintReq)
	if mintRec.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%s", mintRec.Code, mintRec.Body.String())
	}

	var mr mintResponse
	if err := json.Unmarshal(mintRec.Body.Bytes(), &mr); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mr.URL, "https://dl.example.com/download/v1.") {
		t.Fatalf("unexpected minted url: %q", mr.URL)
	}

	dlReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	dlReq.RemoteAddr = "198.51.100.42:54321"
	dlRec := httptest.NewRecorder()
	srv.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !bytes.Equal(dlRec.Body.Bytes(), payload) {
		t.Fatalf("download failed: status=%d body=%q", dlRec.Code, dlRec.Body.String())
	}

	badReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	badReq.RemoteAddr = "203.0.113.5:54321"
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched ip, got %d", badRec.Code)
	}
}

func TestTrustedProxySpoofProtection(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cdn := []netip.Prefix{netip.MustParsePrefix("10.5.0.0/16")}

	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "198.51.100.9:1234"
	r1.Header.Set("X-Forwarded-For", "203.0.113.1")
	if got := clientip.FromRequest(r1, trusted, cdn); got.String() != "198.51.100.9" {
		t.Fatalf("untrusted XFF should be ignored, got %s", got)
	}

	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "10.1.2.3:1234"
	r2.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.1")
	if got := clientip.FromRequest(r2, trusted, cdn); got.String() != "203.0.113.1" {
		t.Fatalf("spoofed XFF prefix should be discarded, got %s", got)
	}

	r3 := httptest.NewRequest(http.MethodGet, "/", nil)
	r3.RemoteAddr = "10.1.2.3:1234"
	r3.Header.Set("CF-Connecting-IP", "203.0.113.7")
	r3.Header.Set("X-Forwarded-For", "203.0.113.1")
	if got := clientip.FromRequest(r3, trusted, cdn); got.String() != "203.0.113.1" {
		t.Fatalf("non-CDN peer must not set CF-Connecting-IP, got %s", got)
	}

	r4 := httptest.NewRequest(http.MethodGet, "/", nil)
	r4.RemoteAddr = "10.5.1.1:1234"
	r4.Header.Set("CF-Connecting-IP", "203.0.113.7")
	if got := clientip.FromRequest(r4, trusted, cdn); got.String() != "203.0.113.7" {
		t.Fatalf("CDN peer should set the client IP, got %s", got)
	}
}

func TestHealthAndMetrics(t *testing.T) {
	srv := newTestServer(t, nil, nil)

	hRec := httptest.NewRecorder()
	srv.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hRec.Code != http.StatusOK {
		t.Fatalf("healthz=%d", hRec.Code)
	}

	mRec := httptest.NewRecorder()
	srv.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "dlproxy_bytes_sent_total") {
		t.Fatalf("metrics=%d body=%q", mRec.Code, mRec.Body.String())
	}
}

func TestMaxConcurrentPerIPBehindTrustedProxy(t *testing.T) {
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

	kr, err := token.NewKeyRing(1, map[int]string{1: "test-master-secret"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		Keys:           kr,
		Streamer:       proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true, MaxConcurrentPerIP: 1}),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	})
	if err != nil {
		t.Fatal(err)
	}

	tok, err := kr.Seal(token.MintRequest{TargetURL: origin.URL + "/file.bin", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	done1 := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
		req.RemoteAddr = "10.0.0.2:1000"
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		done1 <- rec.Code
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not start")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
	req2.RemoteAddr = "10.0.0.3:2000"
	req2.Header.Set("X-Forwarded-For", "198.51.100.77")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for same forwarded client IP, got %d", rec2.Code)
	}

	unblock()
	if code := <-done1; code != http.StatusOK {
		t.Fatalf("first request status=%d, want 200", code)
	}
}

func TestASNBindingAndMaxDownloadsEndToEnd(t *testing.T) {
	payload := []byte("one-time-asn-bound-payload")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "secret.bin", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer origin.Close()

	srv := newTestServer(t,
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	)

	mintBody := `{"url":"` + origin.URL + `/secret.bin","asn":55836,"max_downloads":1}`
	mintReq := httptest.NewRequest(http.MethodPost, "/api/mint", strings.NewReader(mintBody))
	mintReq.Header.Set("Authorization", "Bearer admin-secret")
	mintRec := httptest.NewRecorder()
	srv.ServeHTTP(mintRec, mintReq)
	if mintRec.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%s", mintRec.Code, mintRec.Body.String())
	}
	var mr mintResponse
	if err := json.Unmarshal(mintRec.Body.Bytes(), &mr); err != nil {
		t.Fatal(err)
	}

	spoofReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	spoofReq.RemoteAddr = "198.51.100.9:1111"
	spoofReq.Header.Set("CF-Connecting-ASN", "55836")
	spoofRec := httptest.NewRecorder()
	srv.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusForbidden {
		t.Fatalf("spoofed ASN expected 403, got %d", spoofRec.Code)
	}

	wrongReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	wrongReq.RemoteAddr = "10.0.0.2:1111"
	wrongReq.Header.Set("CF-Connecting-ASN", "13335")
	wrongRec := httptest.NewRecorder()
	srv.ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusForbidden {
		t.Fatalf("wrong ASN expected 403, got %d", wrongRec.Code)
	}

	headReq := httptest.NewRequest(http.MethodHead, "/download/"+mr.Token, nil)
	headReq.RemoteAddr = "10.0.0.2:1111"
	headReq.Header.Set("CF-Connecting-ASN", "55836")
	headRec := httptest.NewRecorder()
	srv.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD expected 200, got %d", headRec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	okReq.RemoteAddr = "10.0.0.2:1111"
	okReq.Header.Set("CF-Connecting-ASN", "55836")
	okRec := httptest.NewRecorder()
	srv.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !bytes.Equal(okRec.Body.Bytes(), payload) {
		t.Fatalf("first GET failed: status=%d body=%q", okRec.Code, okRec.Body.String())
	}

	secondReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	secondReq.RemoteAddr = "10.0.0.2:1111"
	secondReq.Header.Set("CF-Connecting-ASN", "55836")
	secondRec := httptest.NewRecorder()
	srv.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusGone {
		t.Fatalf("second GET expected 410, got %d", secondRec.Code)
	}
}

func TestFailedDownloadDoesNotConsumeQuota(t *testing.T) {
	var healthy atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			http.Error(w, "origin unavailable", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("payload"))
	}))
	defer origin.Close()

	srv := newTestServer(t, nil, nil)
	kr := srv.cfg.Keys
	tok, err := kr.Seal(token.MintRequest{
		TargetURL:    origin.URL + "/file.bin",
		MaxDownloads: 1,
		TTL:          time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	failed := httptest.NewRecorder()
	srv.ServeHTTP(failed, httptest.NewRequest(http.MethodGet, "/download/"+tok, nil))
	if failed.Code != http.StatusBadGateway {
		t.Fatalf("upstream failure: status=%d, want 502", failed.Code)
	}

	healthy.Store(true)
	ok := httptest.NewRecorder()
	srv.ServeHTTP(ok, httptest.NewRequest(http.MethodGet, "/download/"+tok, nil))
	if ok.Code != http.StatusOK {
		t.Fatalf("retry after failure: status=%d, want 200", ok.Code)
	}

	second := httptest.NewRecorder()
	srv.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/download/"+tok, nil))
	if second.Code != http.StatusGone {
		t.Fatalf("quota should be consumed by the successful attempt, got %d", second.Code)
	}
}

func TestRangeContinuationSharesDownloadSlot(t *testing.T) {
	payload := bytes.Repeat([]byte("range-data-"), 512)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "ranges.bin", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer origin.Close()

	srv := newTestServer(t, nil, nil)
	tok, err := srv.cfg.Keys.Seal(token.MintRequest{
		TargetURL:    origin.URL + "/ranges.bin",
		MaxDownloads: 1,
		TTL:          time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := func(rangeHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	if rec := request("bytes=0-9"); rec.Code != http.StatusPartialContent {
		t.Fatalf("first range: status=%d, want 206", rec.Code)
	}
	if rec := request("bytes=10-19"); rec.Code != http.StatusPartialContent {
		t.Fatalf("continuation range: status=%d, want 206", rec.Code)
	}
	if rec := request(""); rec.Code != http.StatusGone {
		t.Fatalf("full download after a completed session: status=%d, want 410", rec.Code)
	}
}

func TestExpiredAndTamperedTokens(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	kr, err := token.NewKeyRing(1, map[int]string{1: "test-master-secret"})
	if err != nil {
		t.Fatal(err)
	}
	streamer := proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true})
	srv, err := New(Config{
		Keys:       kr,
		Streamer:   streamer,
		DefaultTTL: time.Minute,
		MaxTTL:     time.Hour,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	expired, err := kr.Seal(token.MintRequest{
		TargetURL: "https://example.com/file.bin",
		TTL:       time.Minute,
		Now:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	expiredRec := httptest.NewRecorder()
	srv.ServeHTTP(expiredRec, httptest.NewRequest(http.MethodGet, "/download/"+expired, nil))
	if expiredRec.Code != http.StatusGone {
		t.Fatalf("expired token: status=%d, want 410", expiredRec.Code)
	}

	valid, err := kr.Seal(token.MintRequest{
		TargetURL: "https://example.com/file.bin",
		TTL:       time.Hour,
		Now:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected token shape: %q", valid)
	}
	parts[1] = parts[1][:len(parts[1])-2] + "AA"
	tamperedRec := httptest.NewRecorder()
	srv.ServeHTTP(tamperedRec, httptest.NewRequest(http.MethodGet, "/download/"+strings.Join(parts, "."), nil))
	if tamperedRec.Code != http.StatusForbidden {
		t.Fatalf("tampered token: status=%d, want 403", tamperedRec.Code)
	}
}

func TestMintValidation(t *testing.T) {
	srv := newTestServer(t, nil, nil)

	tests := []struct {
		name string
		body string
		code int
	}{
		{"disabled", `{"url":"https://example.com/a.zip"}`, http.StatusForbidden},
		{"unknown field", `{"url":"https://example.com/a.zip","max_download":1}`, http.StatusBadRequest},
		{"zero ttl", `{"url":"https://example.com/a.zip","ttl_seconds":0}`, http.StatusBadRequest},
		{"over max ttl", `{"url":"https://example.com/a.zip","ttl_seconds":999999999}`, http.StatusBadRequest},
		{"ttl overflow", `{"url":"https://example.com/a.zip","ttl_seconds":18446744074}`, http.StatusBadRequest},
		{"oversized filename", `{"url":"https://example.com/a.zip","filename":"` + strings.Repeat("a", 20<<10) + `"}`, http.StatusBadRequest},
		{"bad scheme", `{"url":"file:///etc/passwd"}`, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adminToken := "admin-secret"
			if tc.name == "disabled" {
				adminToken = ""
			}
			srv.cfg.AdminToken = adminToken
			req := httptest.NewRequest(http.MethodPost, "/api/mint", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer admin-secret")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != tc.code {
				t.Fatalf("status=%d, want %d (body %s)", rec.Code, tc.code, rec.Body.String())
			}
		})
	}
}

func TestMemoryUsageStoreReservesOneSlot(t *testing.T) {
	store := NewMemoryUsageStore(time.Minute)
	now := time.Now().UTC()
	results := make(chan bool, 32)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lease, ok := store.Reserve(DownloadRequest{
				ID:        "token",
				Max:       1,
				ExpiresAt: now.Add(time.Hour),
				Now:       now,
			})
			if ok {
				lease.Commit()
			}
			results <- ok
		}()
	}
	wg.Wait()
	close(results)

	allowed := 0
	for ok := range results {
		if ok {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("allowed=%d, want exactly 1", allowed)
	}
}

func TestTokenFromUnknownKeyIsRejected(t *testing.T) {
	oldRing, err := token.NewKeyRing(1, map[int]string{1: "old-secret-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := oldRing.Seal(token.MintRequest{TargetURL: "https://example.com/a.zip", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	newRing, err := token.NewKeyRing(2, map[int]string{2: "new-secret-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		Keys:     newRing,
		Streamer: proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true}),
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/download/"+tok, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}
}

func TestASNHeaderIgnoredFromNonCDNProxy(t *testing.T) {
	payload := []byte("cdn-only")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer origin.Close()

	srv := newTestServer(t,
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		[]netip.Prefix{netip.MustParsePrefix("10.5.0.0/16")},
	)
	tok, err := srv.cfg.Keys.Seal(token.MintRequest{
		TargetURL: origin.URL + "/file.bin",
		ASN:       64500,
		TTL:       time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("CF-Connecting-ASN", "64500")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}
}

func TestFileUsageStorePersistsCommittedDownloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	now := time.Now().UTC()
	store, err := NewFileUsageStore(path, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok := store.Reserve(DownloadRequest{
		ID:        "token-id",
		Max:       1,
		ExpiresAt: now.Add(time.Hour),
		Now:       now,
	})
	if !ok {
		t.Fatal("reserve failed")
	}
	lease.Commit()

	reloaded, err := NewFileUsageStore(path, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Reserve(DownloadRequest{
		ID:        "token-id",
		Max:       1,
		ExpiresAt: now.Add(time.Hour),
		Now:       now.Add(time.Second),
	}); ok {
		t.Fatal("download quota did not survive a restart")
	}
	if _, ok := reloaded.Reserve(DownloadRequest{
		ID:        "token-id",
		Max:       1,
		ExpiresAt: now.Add(time.Hour),
		Now:       now.Add(time.Second),
		Range:     true,
	}); !ok {
		t.Fatal("range continuation should share the persisted session")
	}
}

func TestFileUsageStoreDropsExpiredEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	now := time.Now().UTC()
	store, err := NewFileUsageStore(path, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok := store.Reserve(DownloadRequest{
		ID:        "expired",
		Max:       1,
		ExpiresAt: now.Add(-time.Hour),
		Now:       now.Add(-2 * time.Hour),
	})
	if !ok {
		t.Fatal("reserve failed")
	}
	lease.Commit()

	reloaded, err := NewFileUsageStore(path, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Reserve(DownloadRequest{
		ID:        "expired",
		Max:       1,
		ExpiresAt: now.Add(time.Hour),
		Now:       now,
	}); !ok {
		t.Fatal("expired quota entry was not dropped")
	}
}

func TestRangeContinuationWindowDoesNotSlide(t *testing.T) {
	store := NewMemoryUsageStore(time.Minute)
	now := time.Now().UTC()
	lease, ok := store.Reserve(DownloadRequest{
		ID:        "token-id",
		Max:       1,
		ExpiresAt: now.Add(time.Hour),
		Now:       now,
	})
	if !ok {
		t.Fatal("reserve failed")
	}
	lease.Commit()

	if _, ok := store.Reserve(DownloadRequest{
		ID: "token-id", Max: 1, ExpiresAt: now.Add(time.Hour), Now: now.Add(30 * time.Second), Range: true,
	}); !ok {
		t.Fatal("range continuation inside the window was rejected")
	}
	if _, ok := store.Reserve(DownloadRequest{
		ID: "token-id", Max: 1, ExpiresAt: now.Add(time.Hour), Now: now.Add(90 * time.Second), Range: true,
	}); ok {
		t.Fatal("range continuation extended the session window")
	}
}

func TestFileUsageStoreRejectsUnwritablePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "usage.json")
	if _, err := NewFileUsageStore(path, time.Minute, nil); err == nil {
		t.Fatal("expected a missing directory to be rejected")
	}
}
