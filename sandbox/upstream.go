package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// UpstreamChain sends every connection a task's egress proxy would dial
// through a chain of upstream proxies instead: each hop is an HTTP proxy
// (host:port) reached over TCP, and the last hop dials the target. The chain
// gives a task an exit that is not the runner host's own IP — an external VPS
// exit, or several hops — while the policy still decides what may be reached:
// the proxy checks the target as usual and only the dial moves.
//
// Hops are tried in order; a hop that cannot be reached or answers a failed
// CONNECT falls through to the next one, and the last hop's failure is the
// connection's failure. An empty chain dials directly, as before.
type UpstreamChain struct {
	Hops []string // HTTP proxy host:port list, in order
	// DialHop opens the connection to a hop; nil uses a net.Dialer.
	DialHop func(ctx context.Context, network, addr string) (net.Conn, error)

	next atomic.Uint64 // round-robin cursor over Hops
}

// hopAt returns the hop idx names, modulo the chain length.
func (c *UpstreamChain) hopAt(idx uint64) string {
	if len(c.Hops) == 0 {
		return ""
	}
	return c.Hops[idx%uint64(len(c.Hops))]
}

// nextHop returns the hop the next connection starts at: the chain is a pool,
// so consecutive connections spread over the hops (an IP pool when the hops
// are addresses with different source IPs).
func (c *UpstreamChain) nextHop() string { return c.hopAt(c.next.Add(1) - 1) }

func (c *UpstreamChain) dial(ctx context.Context, addr string) (net.Conn, error) {
	if c.DialHop != nil {
		return c.DialHop(ctx, "tcp", addr)
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", addr)
}

// Dial dials target through the chain, starting at the round-robin hop. It
// returns the connection and the address of the hop that made it.
func (c *UpstreamChain) Dial(ctx context.Context, target string) (net.Conn, string, error) {
	return c.dialFrom(ctx, target, c.next.Add(1)-1)
}

func (c *UpstreamChain) dialFrom(ctx context.Context, target string, idx uint64) (net.Conn, string, error) {
	if len(c.Hops) == 0 {
		conn, err := c.dial(ctx, target)
		return conn, target, err
	}
	var lastErr error
	for i := uint64(0); i < uint64(len(c.Hops)); i++ {
		hop := c.hopAt(idx + i)
		conn, err := c.dialHop(ctx, hop, target)
		if err == nil {
			return conn, hop, nil
		}
		lastErr = err
	}
	return nil, "", fmt.Errorf("upstream chain: all %d hops failed: %w", len(c.Hops), lastErr)
}

// dialHop opens target through one hop: connect to the hop, then send a
// CONNECT for target and wait for its 200.
func (c *UpstreamChain) dialHop(ctx context.Context, hop, target string) (net.Conn, error) {
	conn, err := c.dial(ctx, hop)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("hop %s answered CONNECT with %s", hop, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// The hop sent past the CONNECT response: keep it for the relay.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// upstreamPool is the runner's shared view of the configured chain.
var upstreamPool atomic.Pointer[UpstreamChain]

// SetUpstreamChain publishes the chain new task proxies are built with; nil
// (or an empty hop list) clears it and proxies dial targets directly.
func SetUpstreamChain(hops []string) {
	hops = cleanHops(hops)
	if len(hops) == 0 {
		upstreamPool.Store(nil)
		return
	}
	upstreamPool.Store(&UpstreamChain{Hops: hops})
}

// CurrentUpstreamChain is the chain task proxies dial through, or nil.
func CurrentUpstreamChain() *UpstreamChain { return upstreamPool.Load() }

// cleanHops trims, drops empties and validates each hop as host:port with a
// numeric port.
func cleanHops(hops []string) []string {
	var out []string
	for _, h := range hops {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		host, port, err := net.SplitHostPort(h)
		if err != nil || host == "" {
			continue
		}
		if _, err := strconv.Atoi(port); err != nil {
			continue
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out
}

// ParseUpstreamHops splits a comma-separated ARTEX_EGRESS_UPSTREAMS value.
func ParseUpstreamHops(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return cleanHops(out)
}

// hopPoolState tracks per-hop health for the pool report.
type hopPoolState struct {
	mu     sync.Mutex
	uses   map[string]uint64
	fails  map[string]uint64
	known  map[string]bool
}

var hopPool = &hopPoolState{uses: map[string]uint64{}, fails: map[string]uint64{}, known: map[string]bool{}}

func (s *hopPoolState) record(hop string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.known[hop] = true
	if ok {
		s.uses[hop]++
	} else {
		s.fails[hop]++
	}
}

// HopPoolStats is the per-hop use/fail counter of the chain, for the runner's
// health output.
type HopPoolStats struct {
	Hop   string `json:"hop"`
	Uses  uint64 `json:"uses"`
	Fails uint64 `json:"fails"`
}

// HopPoolSnapshot returns the counters of every hop seen so far.
func HopPoolSnapshot() []HopPoolStats {
	s := hopPool
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]HopPoolStats, 0, len(s.known))
	for hop := range s.known {
		out = append(out, HopPoolStats{Hop: hop, Uses: s.uses[hop], Fails: s.fails[hop]})
	}
	return out
}
