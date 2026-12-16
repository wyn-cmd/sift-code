package control

import (
	"testing"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/runtime/agent"
	"reasonix/internal/safety/permission"
	"reasonix/internal/state/sessionstore"
)

func TestCompactAdaptiveFollowsPermissionAutoAndConfig(t *testing.T) {
	exec := agent.New(nil, nil, sessionstore.NewSession("sys"), agent.Options{ContextWindow: 100_000}, event.Discard)
	c := New(Options{Executor: exec, Policy: permission.New("ask", nil, nil, nil), Sink: event.Discard})
	if exec.CompactAdaptive() {
		t.Fatal("adaptive compaction started without auto mode or config")
	}
	c.SetToolApprovalMode(ToolApprovalAuto)
	if !exec.CompactAdaptive() {
		t.Fatal("permission-mode auto did not enable adaptive compaction")
	}
	c.SetToolApprovalMode(ToolApprovalYolo)
	if exec.CompactAdaptive() {
		t.Fatal("YOLO kept adaptive compaction without the setting")
	}
	c.SetToolApprovalMode(ToolApprovalAuto)
	c.SetToolApprovalMode(ToolApprovalAsk)
	if exec.CompactAdaptive() {
		t.Fatal("leaving auto did not disable adaptive compaction")
	}

	configured := agent.New(nil, nil, sessionstore.NewSession("sys"), agent.Options{ContextWindow: 100_000}, event.Discard)
	c2 := New(Options{Executor: configured, Policy: permission.New("ask", nil, nil, nil), CompactMode: config.CompactModeAuto, Sink: event.Discard})
	if !configured.CompactAdaptive() {
		t.Fatal("config compact_mode auto did not enable adaptive compaction")
	}
	c2.SetToolApprovalMode(ToolApprovalYolo)
	if !configured.CompactAdaptive() {
		t.Fatal("YOLO disabled config-enabled adaptive compaction")
	}

	headless := agent.New(nil, nil, sessionstore.NewSession("sys"), agent.Options{ContextWindow: 100_000}, event.Discard)
	c3 := New(Options{Executor: headless, Policy: permission.New("ask", nil, nil, nil), Sink: event.Discard})
	c3.ApplyHeadlessApprovalMode(ToolApprovalAuto)
	if !headless.CompactAdaptive() {
		t.Fatal("headless permission-mode auto did not enable adaptive compaction")
	}
}
