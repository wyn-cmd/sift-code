package agent

import (
	"context"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/contract/tool"
	"reasonix/internal/state/sessionstore"
)

func adaptiveAgent(t *testing.T, adaptive bool, msgs ...provider.Message) *Agent {
	t.Helper()
	sess := &sessionstore.Session{Messages: msgs}
	return New(&fakeProvider{reply: "ok"}, tool.NewRegistry(), sess, Options{
		ContextWindow:   100_000,
		CompactRatio:    0.90,
		CompactAdaptive: adaptive,
		ArchiveDir:      testenv.TempDir(t),
	}, event.Discard)
}

func TestAdaptiveCompactNeedsALongSessionSignal(t *testing.T) {
	single := adaptiveAgent(t, true,
		provider.Message{Role: provider.RoleUser, Content: "one long prompt"},
	)
	if announce := single.window().observeAdaptiveCompact(single.window().modelVisibleMessages(), 75_000); announce {
		t.Fatal("a single untutored observation announced an early fold")
	}
	if got := single.CompactRatio(); got != 0.90 {
		t.Fatalf("single-prompt ratio = %v, want 0.90", got)
	}

	multi := adaptiveAgent(t, true,
		provider.Message{Role: provider.RoleUser, Content: "first"},
		provider.Message{Role: provider.RoleAssistant, Content: "ok"},
		provider.Message{Role: provider.RoleUser, Content: "second"},
	)
	if announce := multi.window().observeAdaptiveCompact(multi.window().modelVisibleMessages(), 75_000); !announce {
		t.Fatal("a multi-turn session above 70% did not announce early fold")
	}
	if got := multi.CompactRatio(); got != 0.70 {
		t.Fatalf("multi-turn ratio = %v, want 0.70", got)
	}
	if announce := multi.window().observeAdaptiveCompact(multi.window().modelVisibleMessages(), 76_000); announce {
		t.Fatal("the auto-fold notice was announced twice")
	}
}

func TestAdaptiveCompactMidTurnAndCrossingSoonSignals(t *testing.T) {
	mid := adaptiveAgent(t, true,
		provider.Message{Role: provider.RoleUser, Content: "work", CreatedAt: 11},
		provider.Message{Role: provider.RoleAssistant, ToolCalls: []provider.ToolCall{{ID: "c1", Name: "bash"}}},
		provider.Message{Role: provider.RoleTool, ToolCallID: "c1", Name: "bash", Content: "output"},
	)
	mid.activeTurnCreatedAt.Store(11)
	if announce := mid.window().observeAdaptiveCompact(mid.window().modelVisibleMessages(), 75_000); !announce {
		t.Fatal("a mid-turn tool loop above 70% did not engage early fold")
	}
	if got := mid.CompactRatio(); got != 0.70 {
		t.Fatalf("mid-turn ratio = %v, want 0.70", got)
	}

	cross := adaptiveAgent(t, true,
		provider.Message{Role: provider.RoleUser, Content: "one long prompt"},
	)
	visible := cross.window().modelVisibleMessages()
	cross.window().observeAdaptiveCompact(visible, 70_000)
	cross.window().observeAdaptiveCompact(visible, 79_000)
	if got := cross.CompactRatio(); got != 0.70 {
		t.Fatalf("growth crossing the 90%% threshold gave ratio = %v, want 0.70", got)
	}
}

func TestAdaptiveCompactIsOffInFixedModeAndUsesNoPrompts(t *testing.T) {
	fixed := adaptiveAgent(t, false,
		provider.Message{Role: provider.RoleUser, Content: "first"},
		provider.Message{Role: provider.RoleAssistant, Content: "ok"},
		provider.Message{Role: provider.RoleUser, Content: "second"},
	)
	if announce := fixed.window().observeAdaptiveCompact(fixed.window().modelVisibleMessages(), 75_000); announce {
		t.Fatal("fixed mode announced an auto fold")
	}
	if got := fixed.CompactRatio(); got != 0.90 {
		t.Fatalf("fixed ratio = %v, want 0.90", got)
	}

	auto := adaptiveAgent(t, true,
		provider.Message{Role: provider.RoleUser, Content: "first"},
		provider.Message{Role: provider.RoleAssistant, Content: "ok"},
		provider.Message{Role: provider.RoleUser, Content: "second"},
	)
	auto.window().observeAdaptiveCompact(auto.window().modelVisibleMessages(), 75_000)
	if prov := auto.svc.prov.(*fakeProvider); len(prov.got) != 0 {
		t.Fatalf("adaptive estimator made %d provider request(s)", len(prov.got))
	}
}

func TestAdaptiveCompactFoldTriggersAtSeventyPercentWithNotice(t *testing.T) {
	var notices []event.Event
	sess := foldableSessionOverForce(12)
	a := New(&fakeProvider{reply: "ok"}, tool.NewRegistry(), sess, Options{
		ContextWindow:   20_000,
		CompactRatio:    0.90,
		CompactAdaptive: true,
		ArchiveDir:      testenv.TempDir(t),
	}, event.FuncSink(func(e event.Event) {
		if e.Kind == event.Notice && e.Code == event.NoticeCodeCompactAuto {
			notices = append(notices, e)
		}
	}))
	_, err := a.window().contextManager().Prepare(context.Background(), ContextPreparePolicy{
		Trigger: CompactionTriggerPressure, ObservedInputTokens: 15_000,
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if got := a.CompactTrigger(); got != 14_000 {
		t.Fatalf("auto trigger = %d, want 70%% of 20000 (14000)", got)
	}
	if len(notices) != 1 || notices[0].Text == "" {
		t.Fatalf("auto-fold notices = %+v, want one with guidance text", notices)
	}
	if a.CompactAdaptive() != true {
		t.Fatal("adaptive mode did not stay enabled")
	}
}
