package server

import (
	"context"
	"errors"
	"testing"
)

// A settling task refuses a main-agent chat turn cleanly: the message is not
// admitted into a run that is already ending, and the caller gets a distinct
// error it can retry on, instead of a silent drop or a confusing busy reply.
func TestStartTaskChatRefusesWhileSettling(t *testing.T) {
	task := &Task{ID: "201", Status: "running"}
	e := NewEngine(nil)
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	s := &Server{m: m, engine: e, ctx: context.Background(), chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	e.settling.Store(task.ID, true)

	mode, _, err := s.startTaskChat(task, taskChatTurn{Message: "pivot now"})
	if !errors.Is(err, errTaskChatSettling) {
		t.Fatalf("startTaskChat while settling = %v (mode %q), want errTaskChatSettling", err, mode)
	}
	// The refusal must not leave the task marked busy.
	if s.chatBusy[task.ID] {
		t.Fatal("settling refusal left the task chat-busy")
	}
}