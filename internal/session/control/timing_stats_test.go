package control

import (
	"testing"
	"time"

	"reasonix/internal/contract/event"
)

func TestTimingTrackerSplitsATurnIntoWaitReplyToolAndOther(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	tr := newTimingTracker()
	tr.observe(event.Event{Kind: event.TurnStarted}, start)
	tr.observe(event.Event{Kind: event.StreamAttempt, StreamAttempt: event.StreamAttemptInfo{ID: "a", Action: event.StreamAttemptBegin}}, start)
	tr.observe(event.Event{Kind: event.StreamAttempt, StreamAttempt: event.StreamAttemptInfo{ID: "a", Action: event.StreamAttemptCommit, FirstTokenMs: 100}}, start.Add(300*time.Millisecond))
	tr.observe(event.Event{Kind: event.StreamAttempt, StreamAttempt: event.StreamAttemptInfo{ID: "b", Action: event.StreamAttemptBegin}}, start.Add(300*time.Millisecond))
	tr.observe(event.Event{Kind: event.StreamAttempt, StreamAttempt: event.StreamAttemptInfo{ID: "b", Action: event.StreamAttemptDiscard}}, start.Add(450*time.Millisecond))
	tr.observe(event.Event{Kind: event.ToolResult, Tool: event.Tool{ID: "t1", DurationMs: 200}}, start.Add(650*time.Millisecond))
	tr.observe(event.Event{Kind: event.TurnDone, WorkDurationMs: 900}, start.Add(900*time.Millisecond))

	got := tr.snapshot()
	if got.Turns != 1 || got.Requests != 2 || got.Retries != 1 || got.ToolCalls != 1 {
		t.Fatalf("counts = %+v", got)
	}
	if got.ModelWaitMs != 250 || got.ModelReplyMs != 200 || got.ToolRunMs != 200 || got.OtherMs != 250 || got.TotalMs != 900 {
		t.Fatalf("durations = %+v, want wait=250 reply=200 tool=200 other=250 total=900", got)
	}
}

func TestTimingStatsStartEmptyAndStayLocal(t *testing.T) {
	c := New(Options{})
	t.Cleanup(c.Close)
	if got := c.TimingStats(); got != (TimingStats{}) {
		t.Fatalf("new controller timing stats = %+v, want zero", got)
	}
	c.EmitExtensionEvent(event.Event{Kind: event.TurnStarted})
	c.EmitExtensionEvent(event.Event{Kind: event.TurnDone, WorkDurationMs: 40})
	if got := c.TimingStats(); got.Turns != 1 || got.TotalMs < 40 {
		t.Fatalf("completed turn stats = %+v", got)
	}
}
