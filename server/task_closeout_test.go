package server

import (
	"strings"
	"testing"
)

// The closeout summary is the operator-facing end-of-task line. It must state the
// verified/unverified split and name what is still owed, and say so plainly when
// there is nothing.
func TestCloseoutSummary(t *testing.T) {
	c := Closeout{Total: 3, Verified: 1, Unverified: 2, Blocked: 0,
		BySeverity:        map[string]int{"critical": 1, "high": 2},
		MissingRemediation: 2, Unbound: 1}
	got := c.CloseoutSummary()
	for _, want := range []string{"3 finding(s)", "1 verified", "2 unverified", "1 critical", "2 high", "2 without remediation advice", "1 without bound traffic evidence"} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary %q missing %q", got, want)
		}
	}
	if s := (Closeout{}).CloseoutSummary(); s != "Closeout: no findings were recorded this task." {
		t.Fatalf("empty closeout: %q", s)
	}
}
