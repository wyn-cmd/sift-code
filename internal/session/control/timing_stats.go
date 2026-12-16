package control

import (
	"sync"
	"time"

	"reasonix/internal/contract/event"
)

// TimingStats is the session's host-local wall-clock accounting. It never
// enters a prompt, model context, or provider request.
type TimingStats struct {
	Turns        int   `json:"turns"`
	Requests     int   `json:"requests"`
	Retries      int   `json:"retries"`
	ToolCalls    int   `json:"toolCalls"`
	ModelWaitMs  int64 `json:"modelWaitMs"`
	ModelReplyMs int64 `json:"modelReplyMs"`
	ToolRunMs    int64 `json:"toolRunMs"`
	OtherMs      int64 `json:"otherMs"`
	TotalMs      int64 `json:"totalMs"`
}

// timingTracker observes the event stream and sums the time spent waiting for
// the model, streaming its reply, running tools, and the remaining turn time.
type timingTracker struct {
	mu        sync.Mutex
	totals    TimingStats
	turnStart time.Time
	turnOpen  bool
	turnWait  int64
	turnReply int64
	turnTool  int64
	attempts  map[string]time.Time
	toolStart map[string]time.Time
}

func newTimingTracker() *timingTracker {
	return &timingTracker{attempts: map[string]time.Time{}, toolStart: map[string]time.Time{}}
}

func (t *timingTracker) snapshot() TimingStats {
	if t == nil {
		return TimingStats{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.totals
}

func (t *timingTracker) observe(e event.Event, now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch e.Kind {
	case event.TurnStarted:
		if !t.turnOpen {
			t.turnOpen = true
			t.turnStart = now
			t.turnWait, t.turnReply, t.turnTool = 0, 0, 0
			clear(t.attempts)
			clear(t.toolStart)
		}
	case event.StreamAttempt:
		t.observeStreamAttempt(e.StreamAttempt, now)
	case event.ToolDispatch:
		if e.Tool.ID != "" && !e.Tool.Partial {
			if _, ok := t.toolStart[e.Tool.ID]; !ok {
				t.toolStart[e.Tool.ID] = now
			}
		}
	case event.ToolResult:
		t.observeToolResult(e.Tool, now)
	case event.TurnDone:
		t.observeTurnDone(e, now)
	}
}

func (t *timingTracker) observeStreamAttempt(a event.StreamAttemptInfo, now time.Time) {
	id := a.ID
	switch a.Action {
	case event.StreamAttemptBegin:
		if id != "" {
			t.attempts[id] = now
		}
	case event.StreamAttemptCommit:
		start, ok := t.attempts[id]
		delete(t.attempts, id)
		elapsed := int64(0)
		if ok {
			elapsed = max(now.Sub(start).Milliseconds(), 0)
		}
		wait := max(a.FirstTokenMs, 0)
		if elapsed > 0 && wait > elapsed {
			wait = elapsed
		}
		if elapsed == 0 && wait == 0 {
			return
		}
		if elapsed == 0 {
			elapsed = wait
		}
		reply := max(elapsed-wait, 0)
		t.totals.Requests++
		t.totals.ModelWaitMs += wait
		t.totals.ModelReplyMs += reply
		if t.turnOpen {
			t.turnWait += wait
			t.turnReply += reply
		}
	case event.StreamAttemptDiscard:
		start, ok := t.attempts[id]
		delete(t.attempts, id)
		elapsed := int64(0)
		if ok {
			elapsed = max(now.Sub(start).Milliseconds(), 0)
		}
		t.totals.Requests++
		t.totals.Retries++
		t.totals.ModelWaitMs += elapsed
		if t.turnOpen {
			t.turnWait += elapsed
		}
	}
}

func (t *timingTracker) observeToolResult(tool event.Tool, now time.Time) {
	if tool.ID == "" && tool.Name == "" {
		return
	}
	dur := max(tool.DurationMs, 0)
	start, started := t.toolStart[tool.ID]
	if tool.ID != "" {
		delete(t.toolStart, tool.ID)
	}
	if dur == 0 && started {
		dur = max(now.Sub(start).Milliseconds(), 0)
	}
	t.totals.ToolCalls++
	t.totals.ToolRunMs += dur
	if t.turnOpen {
		t.turnTool += dur
	}
}

func (t *timingTracker) observeTurnDone(e event.Event, now time.Time) {
	total := max(e.WorkDurationMs, 0)
	if t.turnOpen {
		elapsed := max(now.Sub(t.turnStart).Milliseconds(), 0)
		total = max(total, elapsed)
		other := max(total-t.turnWait-t.turnReply-t.turnTool, 0)
		t.totals.OtherMs += other
		t.turnOpen = false
		t.turnWait, t.turnReply, t.turnTool = 0, 0, 0
		clear(t.attempts)
		clear(t.toolStart)
	}
	if total <= 0 {
		return
	}
	t.totals.Turns++
	t.totals.TotalMs += total
}

// TimingStats returns the session's local timing breakdown. The numbers are
// observational only and are never part of the model-visible context.
func (c *Controller) TimingStats() TimingStats {
	if c == nil || c.timings == nil {
		return TimingStats{}
	}
	return c.timings.snapshot()
}

type timingEventSink struct {
	event.AuditForwarder
	tracker *timingTracker
}

func (s *timingEventSink) Emit(e event.Event) {
	if s == nil {
		return
	}
	if s.tracker != nil {
		s.tracker.observe(e, time.Now())
	}
	if s.Inner != nil {
		s.Inner.Emit(e)
	}
}
