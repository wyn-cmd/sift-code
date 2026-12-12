package config

import (
	"strings"
	"testing"
)

func TestEgressRedactionSettingsSurviveAUserRewrite(t *testing.T) {
	for _, mode := range []string{"always", "off"} {
		user := "[secrets]\negress_redaction = \"" + mode + "\"\nredact_private_ips = true\nredact_emails = true\n"
		cfg, _ := loadScoped(t, user, "")
		out := RenderTOMLForScope(cfg, RenderScopeUser)
		again, _ := loadScoped(t, out, "")
		s := again.Secrets
		if s.NormalizedEgressRedaction() != mode || !s.RedactPrivateIPs || !s.RedactEmails {
			t.Fatalf("%s: rewrite lost redaction settings:\n%s", mode, out)
		}
	}
	cfg, _ := loadScoped(t, "", "")
	if out := RenderTOMLForScope(cfg, RenderScopeUser); strings.Contains(out, "egress_redaction") || strings.Contains(out, "redact_emails") {
		t.Errorf("defaults rendered redaction keys:\n%s", out)
	}
	project := "[secrets]\negress_redaction = \"off\"\n"
	if p, _ := loadScoped(t, "", project); p.Secrets.NormalizedEgressRedaction() != "auto" {
		t.Error("a project file turned egress redaction off")
	}
}
