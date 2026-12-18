package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// A strict logger reports a line the file cannot take and counts it; the
// coverage interval advances only on lines the file accepted.
func TestEgressLoggerStrictAndCoverage(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "egress.jsonl")
	var stdout bytes.Buffer
	l := NewEgressLogger("task-audit", logFile, &stdout)
	defer l.Close()

	// Best-effort default: a write error is silent and not counted.
	if err := l.Log(EgressLogEntry{Host: "a.example", Port: 443, Decision: "allow"}); err != nil {
		t.Fatalf("best-effort log: %v", err)
	}
	if l.Lost() != 0 {
		t.Fatalf("lost = %d, want 0", l.Lost())
	}
	first, last, n := l.Coverage()
	if first == "" || last == "" || n != 1 {
		t.Fatalf("coverage = %q %q %d, want a covered interval of 1", first, last, n)
	}

	// Close the file so the next write fails, then turn strict on.
	l.mu.Lock()
	f := l.file
	l.file = nil
	l.mu.Unlock()
	_ = f.Close()

	l.SetStrict(true)
	// No file open: the line is dropped but not an error (there is no file to
	// fail on), and coverage does not advance.
	if err := l.Log(EgressLogEntry{Host: "b.example", Port: 443, Decision: "allow"}); err != nil {
		t.Fatalf("strict log with no file: %v", err)
	}
	if _, _, n := l.Coverage(); n != 1 {
		t.Fatalf("coverage advanced with no file: n = %d", n)
	}

	// Reopen a file that rejects writes, so a strict write fails and counts.
	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, nil, 0o644)
	l.mu.Lock()
	bf, err := os.OpenFile(bad, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	l.file = bf
	l.mu.Unlock()
	// Write to a closed descriptor to force a failure deterministically.
	l.mu.Lock()
	_ = bf.Close()
	l.mu.Unlock()
	if err := l.Log(EgressLogEntry{Host: "c.example", Port: 443, Decision: "allow"}); err == nil {
		t.Fatalf("strict log to a closed file: want an error")
	} else if !errors.Is(err, os.ErrClosed) && err.Error() == "" {
		t.Fatalf("strict log error = %v", err)
	}
	if l.Lost() != 1 {
		t.Fatalf("lost = %d, want 1", l.Lost())
	}
}

// The policy exposes the logger's lost count and coverage interval.
func TestEgressPolicyAuditAccessors(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	l := NewEgressLogger("task-audit2", logFile, &bytes.Buffer{})
	defer l.Close()
	pol, err := NewEgressPolicy("task-audit2", []string{"a.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	if pol.AuditLost() != 0 {
		t.Fatalf("AuditLost = %d, want 0", pol.AuditLost())
	}
	pol.logDecision("a.example", 443, "1.2.3.4", "https", "allow", 0)
	if _, _, n := pol.AuditCoverage(); n != 1 {
		t.Fatalf("AuditCoverage n = %d, want 1", n)
	}
	// A nil logger is safe.
	var nilPol *EgressPolicy
	if nilPol.AuditLost() != 0 {
		t.Fatal("nil policy AuditLost")
	}
	if f, _, n := nilPol.AuditCoverage(); f != "" || n != 0 {
		t.Fatal("nil policy AuditCoverage")
	}
}

// A strict policy whose log is behind refuses a new HTTP request with 503.
func TestEgressProxyStrictRefusesWhenBehind(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("strict-1", logFile, io.Discard)
	defer logger.Close()
	pol, err := NewEgressPolicy("strict-1", []string{"allowed.example"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	pol.AuditStrict = true
	proxy := NewEgressProxy(pol)

	// Not behind yet: a request is served (the target dial fails, but not 503).
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := client.Get("http://allowed.example/")
	if err != nil {
		t.Fatalf("request before behind: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		t.Fatalf("refused before the log was behind: %d", resp.StatusCode)
	}

	// Force the log behind, then the next request is refused with 503.
	logger.mu.Lock()
	logger.lost = 1
	logger.mu.Unlock()
	resp2, err := client.Get("http://allowed.example/")
	if err != nil {
		t.Fatalf("request when behind: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status when behind = %d, want 503", resp2.StatusCode)
	}
}