package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// A task created with a per-task noise profile stores it and registers its own
// egress governor; a task without one stays on the process governor (#7).
func TestTaskNoiseProfileCreateAndPatch(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Creation with an explicit profile.
	task, err := m.CreateTaskWithOptions("noise task", "goal", db.TaskCreateOptions{NoiseProfile: "quiet"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if task.NoiseProfile != "quiet" {
		t.Fatalf("stored noise_profile = %q, want quiet", task.NoiseProfile)
	}
	if g := egress.TaskGovernor(task.ID); g == nil || g.Profile().Name != "quiet" {
		t.Fatalf("task governor = %v, want quiet", g)
	}

	// Patch to aggressive republishes the governor.
	updated, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{NoiseProfile: strPtr("aggressive")})
	if err != nil || updated == nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.NoiseProfile != "aggressive" {
		t.Fatalf("patched noise_profile = %q, want aggressive", updated.NoiseProfile)
	}
	if g := egress.TaskGovernor(task.ID); g == nil || g.Profile().Name != "aggressive" {
		t.Fatalf("task governor after patch = %v, want aggressive", g)
	}

	// Patch back to "" removes the per-task governor (follow global).
	updated, err = m.UpdateTaskMetadata(task.ID, db.TaskPatch{NoiseProfile: strPtr("")})
	if err != nil || updated == nil {
		t.Fatalf("patch empty: %v", err)
	}
	if updated.NoiseProfile != "" {
		t.Fatalf("patched noise_profile = %q, want empty", updated.NoiseProfile)
	}
	if g := egress.TaskGovernor(task.ID); g != nil {
		t.Fatalf("task governor after reset = %v, want nil", g)
	}
}

func strPtr(s string) *string { return &s }