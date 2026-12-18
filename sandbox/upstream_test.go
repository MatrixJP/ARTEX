package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHop is one HTTP proxy hop: it answers CONNECT with 200 and relays to
// the target, recording every CONNECT it took.
type fakeHop struct {
	ln     net.Listener
	mu     sync.Mutex
	seen   []string
	failAt int // answer the nth CONNECT with 502 (0 = never)
	n      int
}

func newFakeHop(t *testing.T) *fakeHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHop{ln: ln}
	go h.serve()
	t.Cleanup(func() { ln.Close() })
	return h
}

func (h *fakeHop) serve() {
	for {
		c, err := h.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err != nil || req.Method != http.MethodConnect {
				return
			}
			h.mu.Lock()
			h.n++
			n := h.n
			h.seen = append(h.seen, req.Host)
			h.mu.Unlock()
			if n == h.failAt {
				fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			up, err := net.Dial("tcp", req.Host)
			if err != nil {
				fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			defer up.Close()
			fmt.Fprintf(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			// A deadline ends the relay when either side closes: without it
			// the relay goroutines outlive the test.
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_ = up.SetDeadline(time.Now().Add(10 * time.Second))
			relay(c, up)
		}()
	}
}

func (h *fakeHop) addr() string { return h.ln.Addr().String() }

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyAll(b, a) }()
	go func() { defer wg.Done(); copyAll(a, b) }()
	wg.Wait()
}

func copyAll(dst net.Conn, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// A chain dials the target through its hop: the hop sees the CONNECT and the
// target sees the relayed traffic.
func TestUpstreamChainDialsThroughHop(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "via-chain")
	}))
	defer target.Close()
	hop := newFakeHop(t)

	ch := &UpstreamChain{Hops: []string{hop.addr()}}
	conn, used, err := ch.Dial(context.Background(), target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if used != hop.addr() {
		t.Fatalf("dial used hop %q, want %q", used, hop.addr())
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n")
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "via-chain") {
		t.Fatalf("target response = %q", buf[:n])
	}
	hop.mu.Lock()
	defer hop.mu.Unlock()
	if len(hop.seen) != 1 || hop.seen[0] != target.Listener.Addr().String() {
		t.Fatalf("hop saw %v", hop.seen)
	}
}

// A hop that fails falls through to the next one.
func TestUpstreamChainFallsThrough(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	bad := newFakeHop(t)
	bad.failAt = 1
	good := newFakeHop(t)

	ch := &UpstreamChain{Hops: []string{bad.addr(), good.addr()}}
	conn, used, err := ch.Dial(context.Background(), target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if used != good.addr() {
		t.Fatalf("dial used hop %q, want the second %q", used, good.addr())
	}
}

// Every hop failing is the connection's failure.
func TestUpstreamChainAllHopsFail(t *testing.T) {
	bad1 := newFakeHop(t)
	bad1.failAt = 1
	bad2 := newFakeHop(t)
	bad2.failAt = 1
	ch := &UpstreamChain{Hops: []string{bad1.addr(), bad2.addr()}}
	if _, _, err := ch.Dial(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("dial with all hops failing succeeded")
	}
}

// The chain spreads connections over the hops round-robin.
func TestUpstreamChainRoundRobins(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	h1, h2 := newFakeHop(t), newFakeHop(t)
	ch := &UpstreamChain{Hops: []string{h1.addr(), h2.addr()}}
	used := map[string]int{}
	for i := 0; i < 4; i++ {
		conn, hop, err := ch.Dial(context.Background(), target.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		used[hop]++
	}
	if used[h1.addr()] != 2 || used[h2.addr()] != 2 {
		t.Fatalf("hop use = %v, want 2/2", used)
	}
}

// An empty chain dials directly.
func TestUpstreamChainEmptyDialsDirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "direct")
	}))
	defer target.Close()
	ch := &UpstreamChain{}
	conn, used, err := ch.Dial(context.Background(), target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if used != target.Listener.Addr().String() {
		t.Fatalf("used = %q", used)
	}
}

// ParseUpstreamHops trims and drops invalid entries.
func TestParseUpstreamHops(t *testing.T) {
	got := ParseUpstreamHops(" 10.0.0.1:3128 , bad, :9, host:port, 10.0.0.2:3129 ")
	want := []string{"10.0.0.1:3128", "10.0.0.2:3129"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}