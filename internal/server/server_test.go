package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rebizzz/dlproxy/internal/proxy"
	"github.com/rebizzz/dlproxy/internal/token"
)

func newTestServer(t *testing.T, trusted []netip.Prefix) *Server {
	t.Helper()
	kr, err := token.NewKeyRing(1, map[int]string{1: "test-master-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{
		Keys:           kr,
		Streamer:       proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true}),
		AdminToken:     "admin-secret",
		BaseURL:        "https://dl.example.com",
		DefaultTTL:     time.Hour,
		TrustedProxies: trusted,
	})
}

func TestMintAndDownloadEndToEnd(t *testing.T) {
	payload := []byte("hello-streamed-archive-content")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "pack.zip", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer origin.Close()

	srv := newTestServer(t, nil)

	// Unauthorized mint must fail.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/mint", strings.NewReader(`{"url":"`+origin.URL+`"}`))
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}

	// Authorized mint.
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

	// Download from allowed IP.
	dlReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	dlReq.RemoteAddr = "198.51.100.42:54321"
	dlRec := httptest.NewRecorder()
	srv.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !bytes.Equal(dlRec.Body.Bytes(), payload) {
		t.Fatalf("download failed: status=%d body=%q", dlRec.Code, dlRec.Body.String())
	}

	// Download from different IP must be rejected.
	badReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	badReq.RemoteAddr = "203.0.113.5:54321"
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched ip, got %d", badRec.Code)
	}
}

func TestTrustedProxySpoofProtection(t *testing.T) {
	srv := newTestServer(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})

	// Untrusted peer spoofing X-Forwarded-For should be ignored.
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "198.51.100.9:1234"
	r1.Header.Set("X-Forwarded-For", "203.0.113.1")
	if got := ExtractClientIP(r1, srv.cfg.TrustedProxies); got.String() != "198.51.100.9" {
		t.Fatalf("untrusted XFF should be ignored, got %s", got)
	}

	// Trusted peer forwarding X-Forwarded-For should be honored.
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "10.1.2.3:1234"
	r2.Header.Set("X-Forwarded-For", "203.0.113.1, 10.1.2.3")
	if got := ExtractClientIP(r2, srv.cfg.TrustedProxies); got.String() != "203.0.113.1" {
		t.Fatalf("trusted XFF should be used, got %s", got)
	}
}

func TestHealthAndMetrics(t *testing.T) {
	srv := newTestServer(t, nil)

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
	var once sync.Once

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(started) })
		<-release
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	kr, err := token.NewKeyRing(1, map[int]string{1: "test-master-secret"})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{
		Keys:           kr,
		Streamer:       proxy.NewStreamer(proxy.Options{AllowPrivateUpstream: true, MaxConcurrentPerIP: 1}),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	})

	tok, err := kr.Seal(token.MintRequest{TargetURL: origin.URL + "/file.bin", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	done1 := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
		req.RemoteAddr = "10.0.0.2:1000"
		req.Header.Set("CF-Connecting-IP", "198.51.100.77")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		done1 <- rec.Code
	}()

	<-started

	req2 := httptest.NewRequest(http.MethodGet, "/download/"+tok, nil)
	req2.RemoteAddr = "10.0.0.3:2000"
	req2.Header.Set("CF-Connecting-IP", "198.51.100.77")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for same forwarded client IP, got %d", rec2.Code)
	}

	close(release)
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

	srv := newTestServer(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})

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

	// Spoofed ASN from untrusted peer must fail.
	spoofReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	spoofReq.RemoteAddr = "198.51.100.9:1111"
	spoofReq.Header.Set("CF-Connecting-ASN", "55836")
	spoofRec := httptest.NewRecorder()
	srv.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusForbidden {
		t.Fatalf("spoofed ASN expected 403, got %d", spoofRec.Code)
	}

	// Wrong ASN from trusted proxy must fail.
	wrongReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	wrongReq.RemoteAddr = "10.0.0.2:1111"
	wrongReq.Header.Set("CF-Connecting-ASN", "13335")
	wrongRec := httptest.NewRecorder()
	srv.ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusForbidden {
		t.Fatalf("wrong ASN expected 403, got %d", wrongRec.Code)
	}

	// HEAD must not consume the single download slot.
	headReq := httptest.NewRequest(http.MethodHead, "/download/"+mr.Token, nil)
	headReq.RemoteAddr = "10.0.0.2:1111"
	headReq.Header.Set("CF-Connecting-ASN", "55836")
	headRec := httptest.NewRecorder()
	srv.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD expected 200, got %d", headRec.Code)
	}

	// First GET with matching ASN succeeds.
	okReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	okReq.RemoteAddr = "10.0.0.2:1111"
	okReq.Header.Set("CF-Connecting-ASN", "55836")
	okRec := httptest.NewRecorder()
	srv.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !bytes.Equal(okRec.Body.Bytes(), payload) {
		t.Fatalf("first GET failed: status=%d body=%q", okRec.Code, okRec.Body.String())
	}

	// Second GET exceeds max_downloads=1 and returns 410 Gone.
	secondReq := httptest.NewRequest(http.MethodGet, "/download/"+mr.Token, nil)
	secondReq.RemoteAddr = "10.0.0.2:1111"
	secondReq.Header.Set("CF-Connecting-ASN", "55836")
	secondRec := httptest.NewRecorder()
	srv.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusGone {
		t.Fatalf("second GET expected 410, got %d", secondRec.Code)
	}
}
