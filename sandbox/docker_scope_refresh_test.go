package sandbox

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// A scope approved after the task's proxy was created must reach the proxy on
// the next exec: the request carries the fresh scope, the fingerprint changes,
// and the proxy is rebuilt with the new ARTEX_SCOPE_CIDRS. Before this, the
// proxy kept the scope it was created with and the approval only took effect
// on the next task.
func TestDockerProxyPicksUpScopeApprovedAfterCreation(t *testing.T) {
	ctx := context.Background()
	b, f := newFakeProxyDocker(t)
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("first Exec: %v", err)
	}
	if got := f.envValue("ARTEX_SCOPE_CIDRS"); got != "" {
		t.Fatalf("first proxy scope = %q, want empty", got)
	}
	// The operator approves 172.25.0.7/32 while the task runs; the next exec
	// carries it.
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"172.25.0.7/32"}}); err != nil {
		t.Fatalf("second Exec: %v", err)
	}
	if got := f.envValue("ARTEX_SCOPE_CIDRS"); got != "172.25.0.7/32" {
		t.Fatalf("rebuilt proxy scope = %q, want 172.25.0.7/32", got)
	}
	f.mu.Lock()
	creates := f.creates
	f.mu.Unlock()
	if creates != 2 {
		t.Fatalf("proxies created = %d, want 2 (the first replaced)", creates)
	}
	// An exec with the same scope keeps the proxy.
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"172.25.0.7/32"}}); err != nil {
		t.Fatalf("third Exec: %v", err)
	}
	f.mu.Lock()
	creates = f.creates
	f.mu.Unlock()
	if creates != 2 {
		t.Fatalf("proxies created after an unchanged scope = %d, want 2", creates)
	}
	// The rebuilt proxy admits the approved address and still refuses its
	// neighbours and the hard denies.
	p, err := NewEgressPolicy("n1", nil, ParseCSV(f.envValue("ARTEX_SCOPE_CIDRS")), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ParseCSV(f.envValue("ARTEX_NEVER_CIDRS")) {
		p.Never = append(p.Never, netip.MustParsePrefix(n).Masked())
	}
	if _, err := p.ResolveAndCheck(ctx, "172.25.0.7"); err != nil {
		t.Errorf("approved 172.25.0.7 refused: %v", err)
	}
	for _, denied := range []string{"172.25.0.8", "127.0.0.1", "169.254.169.254"} {
		if _, err := p.ResolveAndCheck(ctx, denied); err == nil {
			t.Errorf("%s admitted, want denied", denied)
		}
	}
	if !strings.Contains(f.envValue("ARTEX_NEVER_CIDRS"), "172.25.0.0/16") {
		t.Errorf("rebuilt proxy never-list lacks the task network: %q", f.envValue("ARTEX_NEVER_CIDRS"))
	}
}