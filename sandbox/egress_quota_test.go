package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func deadlineNow() time.Time { return time.Now().Add(5 * time.Second) }

func TestEgressQuotaByteBudgetRefusesAndCharges(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("quota-bytes", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("quota-bytes", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p.Quota = EgressQuota{MaxBytes: 100}

	// Under the budget: admitted.
	if err := p.ReserveConn("target.example", 443, "http"); err != nil {
		t.Fatalf("reserve under budget: %v", err)
	}
	p.ChargeBytes(60)
	if err := p.ReserveConn("target.example", 443, "http"); err != nil {
		t.Fatalf("reserve at 60/100: %v", err)
	}
	p.ChargeBytes(50) // overshoot to 110: the counter keeps counting
	b, c := p.QuotaSpent()
	if b != 110 || c != 2 {
		t.Fatalf("spent = %d bytes %d conns, want 110/2", b, c)
	}
	// Over the budget: refused, and the refusal is logged as quota_exceeded.
	err = p.ReserveConn("target.example", 443, "http")
	if err == nil {
		t.Fatal("reserve over budget: want an error")
	}
	if !errors.Is(err, ErrEgressQuota) {
		t.Fatalf("reserve over budget: %v, want ErrEgressQuota", err)
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"decision":"quota_exceeded"`)) {
		t.Fatalf("quota refusal not logged: %s", stdout.String())
	}
}

func TestEgressQuotaConnLimit(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("quota-conns", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("quota-conns", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.Quota = EgressQuota{MaxConns: 2}
	if err := p.ReserveConn("a.example", 443, "http"); err != nil {
		t.Fatal(err)
	}
	if err := p.ReserveConn("a.example", 443, "http"); err != nil {
		t.Fatal(err)
	}
	if err := p.ReserveConn("a.example", 443, "http"); err == nil {
		t.Fatal("third reserve: want the connection limit to refuse")
	}
	_, c := p.QuotaSpent()
	if c != 2 {
		t.Fatalf("conns = %d, want 2 (the refusal does not spend)", c)
	}
}

// A scope reload keeps spending the same budget: the counters follow the task.
func TestEgressQuotaSurvivesReload(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("quota-reload", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("quota-reload", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.Quota = EgressQuota{MaxBytes: 100}
	p.Reload = func(context.Context) (*EgressPolicy, error) {
		fresh, _ := NewEgressPolicy("quota-reload", []string{"target.example"}, nil, l)
		return fresh, nil
	}
	if err := p.ReserveConn("target.example", 443, "http"); err != nil {
		t.Fatal(err)
	}
	p.ChargeBytes(100)
	current, err := p.current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := current.ReserveConn("target.example", 443, "http"); err == nil {
		t.Fatal("reloaded policy: want the spent budget to refuse")
	}
}

// The proxy refuses a connection over the byte budget with 429, and charges
// the bytes an allowed tunnel moved.
func TestEgressProxyQuotaRefusal(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("quota-proxy", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("quota-proxy", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p.Quota = EgressQuota{MaxBytes: 10}
	p.ChargeBytes(10) // spend the whole budget up front

	proxy := NewEgressProxy(p)
	req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
	req.Host = "target.example:443"
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 for a spent byte budget", rec.Code)
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"decision":"quota_exceeded"`)) {
		t.Fatalf("proxy refusal not logged: %s", stdout.String())
	}
}

// A SOCKS5 connection over the connection limit is refused with 0x03.
func TestEgressProxySocksQuotaRefusal(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("quota-socks", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("quota-socks", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.Quota = EgressQuota{MaxConns: 1}
	if err := p.ReserveConn("warm.example", 443, "socks5"); err != nil {
		t.Fatal(err)
	}

	proxy := NewEgressProxy(p)
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	done := make(chan struct{})
	go func() {
		proxy.handleSOCKS5Conn(context.Background(), srv)
		close(done)
	}()
	// Greeting + one CONNECT for target.example.
	msg := []byte{0x05, 0x01, 0x00, // no auth
		0x05, 0x01, 0x00, 0x03, 0x0e, 't', 'a', 'r', 'g', 'e', 't', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x01, 0xbb}
	if _, err := cli.Write(msg); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	_ = srv.SetReadDeadline(deadlineNow())
	if _, err := io.ReadFull(cli, greeting); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if buf[1] != 0x03 {
		t.Fatalf("SOCKS reply = 0x%02x, want 0x03 for a spent connection limit", buf[1])
	}
	<-done
}

func TestDeniedByNamesTheRule(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("deny-by", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("deny-by", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "target.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Check(context.Background(), "target.example", 443, "http"); err == nil {
		t.Fatal("denied host: want an error")
	}
	line := stdout.String()
	if !bytes.Contains([]byte(line), []byte(`"denied_by":"blocked by exact_domain rule \"target.example\""`)) {
		t.Fatalf("denied_by missing from the log: %s", line)
	}
}