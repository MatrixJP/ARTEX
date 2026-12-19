package egress

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// A task with its own noise profile paces on its own governor; a task without
// one falls back to the process governor (#7).
func TestForResolvesTaskProfile(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })
	SetProfile(Profile{Name: "off"})

	quiet := RegisterTaskProfile("77", Profiles["quiet"])
	if quiet == nil {
		t.Fatal("RegisterTaskProfile(quiet) returned nil")
	}
	t.Cleanup(func() { RegisterTaskProfile("77", Profile{}) })

	taskCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "77"})
	if g := For(taskCtx); g != quiet {
		t.Fatalf("For(task scope) = %v, want the task governor", g.Profile().Name)
	}
	if g := For(context.Background()); g.Profile().Name != "off" {
		t.Fatalf("For(no scope) = %v, want the process governor", g.Profile().Name)
	}
	// An unrelated task id has no registered profile: it stays on the process governor.
	otherCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "78"})
	if g := For(otherCtx); g.Profile().Name != "off" {
		t.Fatalf("For(unregistered task) = %v, want the process governor", g.Profile().Name)
	}
	// Removing the profile (off) drops the task back to the process governor.
	if g := RegisterTaskProfile("77", Profile{Name: "off"}); g != nil {
		t.Fatalf("RegisterTaskProfile(off) = %v, want nil", g)
	}
	if g := For(taskCtx); g.Profile().Name != "off" {
		t.Fatalf("For(after removal) = %v, want the process governor", g.Profile().Name)
	}
}

// The per-task governor paces independently of the process governor: a task on
// quiet does not consume the process governor's slots and vice versa.
func TestTaskGovernorIsIndependent(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })
	SetProfile(Profiles["aggressive"])
	quiet := RegisterTaskProfile("79", Profiles["quiet"])
	t.Cleanup(func() { RegisterTaskProfile("79", Profile{}) })
	if quiet.Profile().RPS != 2 {
		t.Fatalf("task governor RPS = %v, want 2", quiet.Profile().RPS)
	}
	if Current().Profile().RPS != 20 {
		t.Fatalf("process governor RPS = %v, want 20", Current().Profile().RPS)
	}
}