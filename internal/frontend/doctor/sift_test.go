package doctor

import (
	"strings"
	"testing"

	"reasonix/internal/contract/config"
)

func TestCollectAndRenderSiftReport(t *testing.T) {
	cfg := config.Default()
	cfg.Secrets.EgressRedaction = "always"
	cfg.Secrets.RedactPrivateIPs = true

	rep := CollectSift(cfg)
	if rep.EgressRedaction != "always" || !rep.RedactPrivateIPs {
		t.Fatalf("unexpected redaction report: %+v", rep)
	}
	if len(rep.WynCmdTools) == 0 || len(rep.SystemTools) == 0 {
		t.Fatalf("expected non-empty tool lists: %+v", rep)
	}
	text := RenderSiftText(rep)
	for _, want := range []string{"sift-code security & network diagnostics", "egress_redaction:   always", "wyn-cmd triage CLIs", "system security & network CLIs"} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSiftText missing %q:\n%s", want, text)
		}
	}
}
