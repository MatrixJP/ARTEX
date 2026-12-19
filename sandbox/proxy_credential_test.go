package sandbox

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A credentialed proxy refuses a request without the token, and admits one
// that carries it.
func TestEgressProxyCredentialHTTP(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("cred-http", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("cred-http", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.ProxyToken = "tok-123"

	proxy := NewEgressProxy(p)
	// No credential: refused with 407, logged as auth_failed.
	req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
	req.Host = "target.example:443"
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407 without a credential", rec.Code)
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"decision":"auth_failed"`)) {
		t.Fatalf("auth refusal not logged: %s", stdout.String())
	}

	// Wrong credential: refused.
	req2 := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
	req2.Host = "target.example:443"
	req2.SetBasicAuth("artex", "wrong")
	rec2 := httptest.NewRecorder()
	proxy.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407 with a wrong credential", rec2.Code)
	}

	// Right credential: admitted past the auth check (the dial then fails
	// against the stub resolver, which is a different decision).
	req3 := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
	req3.Host = "target.example:443"
	req3.SetBasicAuth("artex", "tok-123")
	rec3 := httptest.NewRecorder()
	proxy.ServeHTTP(rec3, req3)
	if rec3.Code == http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want the credential accepted", rec3.Code)
	}
}

// A credential-less policy admits everything, as before.
func TestEgressProxyNoCredential(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("cred-none", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("cred-none", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewEgressProxy(p)
	req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
	req.Host = "target.example:443"
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code == http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want no auth refusal without a token", rec.Code)
	}
}

// SOCKS5: a credentialed proxy refuses a no-auth client, and a wrong password.
func TestEgressProxyCredentialSocks(t *testing.T) {
	var stdout bytes.Buffer
	l := NewEgressLogger("cred-socks", "", &stdout)
	defer l.Close()
	p, err := NewEgressPolicy("cred-socks", []string{"target.example"}, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	p.ProxyToken = "tok-123"
	proxy := NewEgressProxy(p)

	// No-auth client against a credentialed proxy: refused after the request.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.handleSOCKS5Conn(context.Background(), conn)
		close(done)
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte{0x05, 0x01, 0x00}); err != nil { // no auth offered
		t.Fatal(err)
	}
	if _, err := cli.Write([]byte{0x05, 0x01, 0x00, 0x03, 0x0e, 't', 'a', 'r', 'g', 'e', 't', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x01, 0xbb}); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(cli, greeting); err != nil {
		t.Fatal(err)
	}
	if greeting[1] != 0x00 {
		t.Fatalf("greeting method = 0x%02x, want no-auth selected", greeting[1])
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(cli, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x01 {
		t.Fatalf("reply = 0x%02x, want 0x01 general failure for a credential-less client", reply[1])
	}
	<-done
	if !bytes.Contains(stdout.Bytes(), []byte(`"decision":"auth_failed"`)) {
		t.Fatalf("auth refusal not logged: %s", stdout.String())
	}

	// Wrong password: refused at the auth subnegotiation.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	done2 := make(chan struct{})
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		proxy.handleSOCKS5Conn(context.Background(), conn)
		close(done2)
	}()
	cli2, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()
	if _, err := cli2.Write([]byte{0x05, 0x01, 0x02}); err != nil { // offers user/pass
		t.Fatal(err)
	}
	g2 := make([]byte, 2)
	if _, err := io.ReadFull(cli2, g2); err != nil {
		t.Fatal(err)
	}
	if g2[1] != 0x02 {
		t.Fatalf("greeting method = 0x%02x, want user/pass selected", g2[1])
	}
	if _, err := cli2.Write([]byte{0x01, 0x05, 'a', 'r', 't', 'e', 'x', 0x04, 'w', 'r', 'o', 'n', 'g'}); err != nil {
		t.Fatal(err)
	}
	status := make([]byte, 2)
	if _, err := io.ReadFull(cli2, status); err != nil {
		t.Fatal(err)
	}
	if status[1] != 0x01 {
		t.Fatalf("auth status = 0x%02x, want 0x01 for a wrong password", status[1])
	}
	<-done2
}