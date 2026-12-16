package serve

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"reasonix/internal/contract/event"
	"reasonix/internal/session/control"
)

func TestStatsRouteReadsControllerTimingStats(t *testing.T) {
	ctrl := control.New(control.Options{})
	t.Cleanup(ctrl.Close)
	ctrl.EmitExtensionEvent(event.Event{Kind: event.TurnStarted})
	ctrl.EmitExtensionEvent(event.Event{Kind: event.TurnDone, WorkDurationMs: 125})
	s := &Server{ctrl: ctrl}
	rec := httptest.NewRecorder()
	s.stats(rec, httptest.NewRequest("GET", "/stats", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got control.TimingStats
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Turns != 1 || got.TotalMs < 125 {
		t.Fatalf("timing stats = %+v", got)
	}
}
