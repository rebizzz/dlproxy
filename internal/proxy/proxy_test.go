package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var testModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestFullDownloadAndRangeStreaming(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1024) // 16 KiB
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "sample.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{AllowPrivateUpstream: true})

	// 1. Full GET
	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rec := httptest.NewRecorder()
	s.ServeDownload(rec, req, origin.URL+"/sample.bin", "custom.zip")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("GET body mismatch (len %d vs %d)", rec.Body.Len(), len(data))
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="custom.zip"` {
		t.Fatalf("unexpected Content-Disposition: %q", got)
	}

	// 2. Partial Range GET (206)
	rangeReq := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	rangeReq.Header.Set("Range", "bytes=100-199")
	rangeRec := httptest.NewRecorder()
	s.ServeDownload(rangeRec, rangeReq, origin.URL+"/sample.bin", "")

	if rangeRec.Code != http.StatusPartialContent {
		t.Fatalf("Range status=%d, want 206", rangeRec.Code)
	}
	if !bytes.Equal(rangeRec.Body.Bytes(), data[100:200]) {
		t.Fatalf("Range body mismatch")
	}
	if got := rangeRec.Header().Get("Content-Range"); got != fmt.Sprintf("bytes 100-199/%d", len(data)) {
		t.Fatalf("unexpected Content-Range: %q", got)
	}

	// 3. HEAD request
	headReq := httptest.NewRequest(http.MethodHead, "/download/tok", nil)
	headRec := httptest.NewRecorder()
	s.ServeDownload(headRec, headReq, origin.URL+"/sample.bin", "")
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d bodyLen=%d", headRec.Code, headRec.Body.Len())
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
		s.ServeDownload(w, r, origin.URL+"/big.bin", "")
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

func TestSSRFBlockedByDefault(t *testing.T) {
	s := NewStreamer(Options{AllowPrivateUpstream: false})
	for _, target := range []string{
		"http://127.0.0.1:8080/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/internal",
		"http://0.1.2.3/local",
		"file:///etc/passwd",
	} {
		req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
		rec := httptest.NewRecorder()
		s.ServeDownload(rec, req, target, "")
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Fatalf("target %q: expected 403/400, got %d", target, rec.Code)
		}
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got := sanitizeFilename(`..\..\etc\passwd`); got != "passwd" {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeFilename("bad\";\r\nX-Evil: 1.zip"); strings.ContainsAny(got, "\"\r\n;") {
		t.Fatalf("unsafe filename: %q", got)
	}
}

func TestMaxConcurrentPerIP(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var firstOnce sync.Once

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			firstOnce.Do(func() { close(started) })
			<-release
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	s := NewStreamer(Options{
		AllowPrivateUpstream: true,
		MaxConcurrentPerIP:   1,
	})

	done1 := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
		req.RemoteAddr = "198.51.100.10:1111"
		rec := httptest.NewRecorder()
		s.ServeDownload(rec, req, origin.URL+"/slow", "")
		done1 <- rec.Code
	}()

	<-started

	// Same IP (different port) must be rejected with 429.
	req2 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	req2.RemoteAddr = "198.51.100.10:2222"
	rec2 := httptest.NewRecorder()
	s.ServeDownload(rec2, req2, origin.URL+"/fast", "")
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("same IP concurrent request: status=%d, want 429", rec2.Code)
	}

	// Different IP must still be allowed.
	req3 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	req3.RemoteAddr = "203.0.113.5:3333"
	rec3 := httptest.NewRecorder()
	s.ServeDownload(rec3, req3, origin.URL+"/fast", "")
	if rec3.Code != http.StatusOK {
		t.Fatalf("different IP request: status=%d, want 200", rec3.Code)
	}

	close(release)
	if code := <-done1; code != http.StatusOK {
		t.Fatalf("first request: status=%d, want 200", code)
	}

	// Slot must be released after first request completes.
	req4 := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	req4.RemoteAddr = "198.51.100.10:4444"
	rec4 := httptest.NewRecorder()
	s.ServeDownload(rec4, req4, origin.URL+"/fast", "")
	if rec4.Code != http.StatusOK {
		t.Fatalf("post-release request: status=%d, want 200", rec4.Code)
	}
}

func TestMaxBytesPerSecThrottling(t *testing.T) {
	// 192 KiB payload with 64 KiB burst and 256 KiB/s rate should take ~0.5s.
	data := bytes.Repeat([]byte("A"), 192*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "throttled.bin", testModTime, bytes.NewReader(data))
	}))
	defer origin.Close()

	s := NewStreamer(Options{
		AllowPrivateUpstream: true,
		MaxBytesPerSec:       256 * 1024,
	})

	req := httptest.NewRequest(http.MethodGet, "/download/tok", nil)
	req.RemoteAddr = "198.51.100.50:1234"
	rec := httptest.NewRecorder()

	start := time.Now()
	s.ServeDownload(rec, req, origin.URL+"/throttled.bin", "")
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK || rec.Body.Len() != len(data) {
		t.Fatalf("status=%d len=%d, want 200 and %d", rec.Code, rec.Body.Len(), len(data))
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("expected throttled transfer to take >=350ms, took %v", elapsed)
	}
}
