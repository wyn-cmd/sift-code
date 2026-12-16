package doctor

import (
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/config"
)

func TestEngagementLineStatesTheTargetLimit(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		e    config.EngagementConfig
		want string
	}{
		"default": {config.EngagementConfig{SelfOwned: true}, "at most 2 active scans per target at once"},
		"set":     {config.EngagementConfig{SelfOwned: true, MaxPerTarget: 6}, "at most 6 active scans per target at once"},
		"capped":  {config.EngagementConfig{MaxPerTarget: 400}, "at most 16 active scans per target at once"},
	} {
		if got := engagementLine(engagementStatus(tc.e, now)); !strings.Contains(got, tc.want) {
			t.Errorf("%s: line = %q, want %q", name, got, tc.want)
		}
	}
}

func TestEngagementLineSaysScansAreRefusedWithoutAuthorisation(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		e    config.EngagementConfig
		want string
	}{
		"nothing recorded": {config.EngagementConfig{}, "NO AUTHORISATION RECORDED"},
		"reference only":   {config.EngagementConfig{Reference: "SOW-1"}, "NO AUTHORISATION RECORDED"},
		"authorised":       {config.EngagementConfig{Reference: "SOW-1", AuthorisedBy: "A. Client"}, "no testing window set"},
		"self-owned":       {config.EngagementConfig{SelfOwned: true}, "no testing window set"},
	} {
		t.Run(name, func(t *testing.T) {
			st := engagementStatus(tc.e, now)
			if got := engagementLine(st); !strings.Contains(got, tc.want) {
				t.Fatalf("line = %q, want it to contain %q", got, tc.want)
			}
			if st.Authorised != (tc.want != "NO AUTHORISATION RECORDED") {
				t.Fatalf("Authorised = %v", st.Authorised)
			}
		})
	}
}
