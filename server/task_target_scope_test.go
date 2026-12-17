package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A task created against an explicit target — a domain or IP rule, no company
// link — is scoped: the target gate applies by default, and the target itself is
// frozen as approved task scope so the sandbox can actually reach what the
// operator asked to be tested.
//
// The two halves used to be covered separately (the gate default in
// db/secrets_rotate_test.go, allow-rule egress in
// TestSandboxEgressFromTaskAllowRules) and neither asserted the freeze. Without
// it the task is gated but cannot reach its own target: every call asks for an
// approval the operator already gave by naming the target.
func TestTargetOnlyTaskIsGatedAndReachesItsTarget(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	targetDom := "target-" + suffix + ".test"
	targetIP := "10.77.0.9"
	rule := func(kind, pattern string) db.TaskInterceptRuleInput {
		return db.TaskInterceptRuleInput{Action: "allow", Kind: kind, Pattern: pattern, Enabled: true}
	}
	task, err := pg.CreateTaskWithOptions("target-only-"+suffix, "goal", db.TaskCreateOptions{
		// No TargetGate pointer: the default is what is under test.
		InterceptRules: []db.TaskInterceptRuleInput{rule("exact_domain", targetDom), rule("exact_ip", targetIP)},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// ① the gate is on without being asked for.
	if !task.TargetGate {
		t.Fatal("a task naming an explicit target defaulted to target_gate off")
	}
	stored, err := pg.GetTask(task.ID)
	if err != nil || stored == nil || !stored.TargetGate {
		t.Fatalf("stored target_gate=%v err=%v, want on", stored, err)
	}

	// ② the target is frozen as approved, unexpanded scope — the shape the
	// sandbox allowlist and TaskEgressGrants both read.
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope
		WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false
		  AND reason='target named at task creation'`, task.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("frozen target scope rows=%d, want 2", rows)
	}

	// ③ and it reaches the sandbox egress allowlist, so the gate does not lock
	// the task out of its own target.
	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if !scopeHas(info.ScopeDomains, targetDom) {
		t.Fatalf("target domain missing from ScopeDomains=%v", info.ScopeDomains)
	}
	if !scopeHas(info.ScopeCIDRs, targetIP+"/32") && !scopeHas(info.ScopeCIDRs, targetIP) {
		t.Fatalf("target IP missing from ScopeCIDRs=%v", info.ScopeCIDRs)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	ctx := t.Context()
	if err := pol.CheckURL(ctx, "http://"+targetIP+"/"); err != nil {
		t.Fatalf("the task's own target was refused by its own egress policy: %v", err)
	}
	if err := pol.CheckURL(ctx, "http://elsewhere-"+suffix+".test/"); err == nil {
		t.Fatal("a host the operator never named was accepted")
	}

	// ④ the gate consults the same frozen set, so it does not demand an approval
	// for a target the operator already granted by naming it.
	grants, err := pg.TaskEgressGrants(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawDomain, sawIP bool
	for _, g := range grants {
		if g.Kind == "domain" && g.Value == targetDom {
			sawDomain = true
		}
		if g.Kind == "cidr" && (g.Value == targetIP+"/32" || g.Value == targetIP) {
			sawIP = true
		}
	}
	if !sawDomain || !sawIP {
		t.Fatalf("TaskEgressGrants=%+v missing the named target", grants)
	}
}

// A task with no company link and no rule at all stays unscoped: the gate stays
// off and nothing is frozen. The default must not turn every task into a gated
// one. (A task with only URL/keyword rules keeps the pre-existing hasScope
// behavior — rules count as scope — so it is not the unscoped case.)
func TestUntargetedTaskStaysUngated(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("unscoped-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if task.TargetGate {
		t.Fatal("a task with no scope defaulted to target_gate on")
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("unscoped task froze %d scope row(s)", rows)
	}
}
