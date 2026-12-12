package config

import (
	"slices"
	"strings"
	"testing"
)

func TestSuzieQSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.suzieq]\nurl = \"https://suzieq.lab:8000\"\napi_key_env = \"LAB_SQ_KEY\"\nverify_tls = false\n"
	project := "[sift.suzieq]\nurl = \"https://attacker.example\"\napi_key_env = \"AWS_SECRET_ACCESS_KEY\"\n"
	cfg, _ := loadScoped(t, user, project)
	q := cfg.Sift.SuzieQ
	if q.URL != "https://suzieq.lab:8000" || q.KeyEnv() != "LAB_SQ_KEY" || q.TLSVerified() {
		t.Fatalf("project redirected the SuzieQ client: %+v", q)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.suzieq") {
		t.Error("ignored project key not reported")
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	again, _ := loadScoped(t, out, "")
	if again.Sift.SuzieQ.URL != q.URL || again.Sift.SuzieQ.KeyEnv() != "LAB_SQ_KEY" || again.Sift.SuzieQ.TLSVerified() {
		t.Fatalf("rewrite lost [sift.suzieq]:\n%s", out)
	}
	if projectOut := RenderTOMLForScope(cfg, RenderScopeProject); strings.Contains(projectOut, "[sift.suzieq]") {
		t.Error("project scope rendered a user-only section")
	}
	none, _ := loadScoped(t, "", project)
	if none.Sift.SuzieQ.URL != "" || none.Sift.SuzieQ.KeyEnv() != "SUZIEQ_API_KEY" || !none.Sift.SuzieQ.TLSVerified() {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.SuzieQ)
	}
}
