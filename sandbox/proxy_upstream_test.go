package sandbox

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// With an upstream chain, the proxy still enforces the policy and the target
// sees the hop's connection, not the proxy's: the exit moved, the decision
// did not.
func TestEgressProxyDialsThroughUpstreamChain(t *testing.T) {
	var targetMu sync.Mutex
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetMu.Lock()
		targetHits++
		targetMu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	hop := newFakeHop(t)

	targetHost, targetPort, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewEgressPolicy("chain", nil, []string{targetHost + "/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = targetPort
	proxy := NewEgressProxy(p)
	proxy.Upstream = &UpstreamChain{Hops: []string{hop.addr()}}

	srv := httptest.NewServer(proxy)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	resp, err := cl.Get("http://" + target.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	targetMu.Lock()
	hits := targetHits
	targetMu.Unlock()
	if hits != 1 {
		t.Fatalf("target hits = %d, want 1", hits)
	}
	hop.mu.Lock()
	seen := append([]string(nil), hop.seen...)
	hop.mu.Unlock()
	if len(seen) != 1 || seen[0] != target.Listener.Addr().String() {
		t.Fatalf("hop saw %v, want the target", seen)
	}

	// An out-of-scope target is still refused before the chain is touched.
	hop.mu.Lock()
	hop.seen = nil
	hop.mu.Unlock()
	dresp, derr := cl.Get("http://192.0.2.10/")
	if derr != nil {
		t.Fatalf("out-of-scope request: %v", derr)
	}
	dresp.Body.Close()
	if dresp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d, want 403", dresp.StatusCode)
	}
	hop.mu.Lock()
	seen = append([]string(nil), hop.seen...)
	hop.mu.Unlock()
	if len(seen) != 0 {
		t.Fatalf("hop saw %v for a denied target, want nothing", seen)
	}
}