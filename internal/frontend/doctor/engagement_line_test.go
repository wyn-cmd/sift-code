package doctor

import (
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/config"
)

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
