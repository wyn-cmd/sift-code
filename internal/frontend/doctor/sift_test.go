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
	for _, want := range []string{"sift-code security & network diagnostics", "egress_redaction:   always", "sqli scope:", "wyn-cmd triage CLIs", "system security & network CLIs"} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSiftText missing %q:\n%s", want, text)
		}
	}
}

func TestSiftReportShowsSuzieQAndReadOnlyMCPWithoutSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.Sift.SuzieQ = config.SuzieQConfig{URL: "https://user:pw@suzieq.lab:8000", APIKeyEnv: "LAB_SQ_KEY"}
	cfg.Plugins = []config.PluginEntry{{Name: "netbox", ReadOnly: true}, {Name: "fs"}}
	t.Setenv("LAB_SQ_KEY", "sq-secret-value")
	rep := CollectSift(cfg)
	if !rep.SuzieQ.KeySet || rep.SuzieQ.KeyEnv != "LAB_SQ_KEY" || !rep.SuzieQ.VerifyTLS || len(rep.ReadOnlyMCP) != 1 || rep.ReadOnlyMCP[0] != "netbox" {
		t.Fatalf("report = %+v", rep)
	}
	text := RenderSiftText(rep)
	for _, banned := range []string{"pw@", "sq-secret-value"} {
		if strings.Contains(text, banned) {
			t.Errorf("report shows %q:\n%s", banned, text)
		}
	}
	for _, want := range []string{"suzieq.lab:8000", "set=true", "read_only MCP:      netbox"} {
		if !strings.Contains(text, want) {
			t.Errorf("report missing %q:\n%s", want, text)
		}
	}
	empty := RenderSiftText(CollectSift(config.Default()))
	if !strings.Contains(empty, "not configured") || !strings.Contains(empty, "--preset netbox") {
		t.Errorf("unconfigured report:\n%s", empty)
	}
}
