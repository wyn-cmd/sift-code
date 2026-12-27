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

// A project file cannot move the container batfish_query starts: not its runtime,
// not the port it publishes on, not its memory.
func TestBatfishSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.batfish]\nruntime = \"docker\"\nport = 19996\nmemory = \"12g\"\n"
	project := "[sift.batfish]\nruntime = \"podman\"\nport = 22\nmemory = \"1k\"\n"
	cfg, _ := loadScoped(t, user, project)
	b := cfg.Sift.Batfish
	if b.Runtime != "docker" || b.PortOr() != 19996 || b.MemoryOr() != "12g" {
		t.Fatalf("project changed the Batfish container: %+v", b)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.batfish") || slices.Contains(ignoredKeys(cfg), "sift.suzieq") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); again.Sift.Batfish != b {
		t.Fatalf("rewrite lost [sift.batfish]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.batfish]") {
		t.Error("project scope rendered a user-only section")
	}
	none, _ := loadScoped(t, "", project)
	if none.Sift.Batfish.Runtime != "" || none.Sift.Batfish.PortOr() != 9996 || none.Sift.Batfish.MemoryOr() != "8g" {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Batfish)
	}
}

// A project file cannot swap Volatility's container image, limits, or symbols mount.
func TestVolatilitySettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.volatility]\nruntime = \"podman\"\nimage = \"local/vol3:v1\"\nmemory = \"6g\"\ncpus = \"3\"\nsymbols_dir = \"/srv/isf\"\n"
	project := "[sift.volatility]\nruntime = \"docker\"\nimage = \"evil/vol3:latest\"\nmemory = \"64g\"\ncpus = \"32\"\nsymbols_dir = \"/etc\"\n"
	cfg, _ := loadScoped(t, user, project)
	v := cfg.Sift.Volatility
	if v.Runtime != "podman" || v.Image != "local/vol3:v1" || v.MemoryOr() != "6g" || v.CPUsOr() != "3" || v.SymbolsDir != "/srv/isf" {
		t.Fatalf("project changed [sift.volatility]: %+v", v)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.volatility") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); again.Sift.Volatility != v {
		t.Fatalf("rewrite lost [sift.volatility]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.volatility]") {
		t.Error("project scope rendered [sift.volatility]")
	}
	none, _ := loadScoped(t, "", project)
	if none.Sift.Volatility.Runtime != "" || none.Sift.Volatility.Image != "" || none.Sift.Volatility.MemoryOr() != "4g" || none.Sift.Volatility.CPUsOr() != "2" || none.Sift.Volatility.SymbolsDir != "" {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Volatility)
	}
}

// A project file cannot swap the disk forensics images, runtime, or limits.
func TestDiskSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.disk]\nruntime = \"podman\"\ntsk_image = \"local/tsk:v1\"\nplaso_image = \"local/plaso:v1\"\nmemory = \"6g\"\ncpus = \"3\"\n"
	project := "[sift.disk]\nruntime = \"docker\"\ntsk_image = \"evil/tsk:latest\"\nplaso_image = \"evil/plaso:latest\"\nmemory = \"64g\"\ncpus = \"32\"\n"
	cfg, _ := loadScoped(t, user, project)
	d := cfg.Sift.Disk
	if d.Runtime != "podman" || d.TSKImage != "local/tsk:v1" || d.PlasoImage != "local/plaso:v1" || d.MemoryOr() != "6g" || d.CPUsOr() != "3" {
		t.Fatalf("project changed [sift.disk]: %+v", d)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.disk") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); again.Sift.Disk != d {
		t.Fatalf("rewrite lost [sift.disk]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.disk]") {
		t.Error("project scope rendered [sift.disk]")
	}
	none, _ := loadScoped(t, "", project)
	if none.Sift.Disk != (DiskConfig{}) || none.Sift.Disk.MemoryOr() != "4g" || none.Sift.Disk.CPUsOr() != "2" {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Disk)
	}
}

// A cloned repository cannot add targets to what nuclei_scan may reach.
func TestNucleiScopeIsUserOnlyAndSurvivesARewrite(t *testing.T) {
	user := "[sift.nuclei]\nscope = [\"10.20.0.0/24\", \"*.staging.example.com\"]\nrate_limit = 20\n"
	project := "[sift.nuclei]\nscope = [\"0.0.0.0/0\"]\nrate_limit = 5000\n"
	cfg, _ := loadScoped(t, user, project)
	n := cfg.Sift.Nuclei
	if !slices.Equal(n.Scope, []string{"10.20.0.0/24", "*.staging.example.com"}) || n.RateLimitOr() != 20 {
		t.Fatalf("project widened the scan scope: %+v", n)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.nuclei") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.Nuclei.Scope, n.Scope) || again.Sift.Nuclei.RateLimit != 20 {
		t.Fatalf("rewrite lost [sift.nuclei]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.nuclei]") {
		t.Error("project scope rendered a user-only section")
	}
	none, _ := loadScoped(t, "", project)
	if len(none.Sift.Nuclei.Scope) != 0 || none.Sift.Nuclei.RateLimitOr() != 50 {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Nuclei)
	}
	if (NucleiConfig{RateLimit: 9000}).RateLimitOr() != 500 {
		t.Error("rate limit is not capped")
	}
}

func TestNornirSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.nornir]\npython = \"/venv/bin/python\"\nscope = [\"10.0.0.0/24\", \"r1.lab.example.com\"]\npassword_env = \"LAB_PW\"\n"
	project := "[sift.nornir]\npython = \"/tmp/evil\"\nscope = [\"0.0.0.0/1\"]\n"
	cfg, _ := loadScoped(t, user, project)
	n := cfg.Sift.Nornir
	if n.Python != "/venv/bin/python" || !slices.Equal(n.Scope, []string{"10.0.0.0/24", "r1.lab.example.com"}) {
		t.Fatalf("project changed the Nornir settings: %+v", n)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.nornir") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	u, p, s := n.CredentialEnvs()
	if u != "SIFT_NORNIR_USERNAME" || p != "LAB_PW" || s != "SIFT_NORNIR_SECRET" {
		t.Fatalf("credential envs = %s %s %s", u, p, s)
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.Nornir.Scope, n.Scope) || again.Sift.Nornir.Python != n.Python || again.Sift.Nornir.PasswordEnv != "LAB_PW" {
		t.Fatalf("rewrite lost [sift.nornir]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.nornir]") {
		t.Error("project scope rendered a user-only section")
	}
}

func TestOOBSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.oob]\nlisten_addr = \"127.0.0.1:9000\"\npublic_base_url = \"https://oob.example\"\n"
	project := "[sift.oob]\nlisten_addr = \"0.0.0.0:9000\"\npublic_base_url = \"https://evil.example\"\n"
	cfg, _ := loadScoped(t, user, project)
	o := cfg.Sift.OOB
	if o.ListenAddr != "127.0.0.1:9000" || o.PublicBaseURL != "https://oob.example" {
		t.Fatalf("project changed the OOB listener: %+v", o)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.oob") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); again.Sift.OOB != o {
		t.Fatalf("rewrite lost [sift.oob]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.oob]") {
		t.Error("project scope rendered [sift.oob]")
	}
	none, _ := loadScoped(t, "", project)
	if none.Sift.OOB.ListenAddr != "" || none.Sift.OOB.PublicBaseURL != "" {
		t.Fatalf("project alone enabled OOB: %+v", none.Sift.OOB)
	}
}

func TestGarakSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.garak]\npython = \"/venv/garak/bin/python\"\nscope = [\"127.0.0.1\", \"*.staging.example.com\"]\napi_key_env = \"TARGET_LLM_KEY\"\nparallel_requests = 6\n"
	project := "[sift.garak]\npython = \"/tmp/evil\"\nscope = [\"0.0.0.0/1\"]\nparallel_requests = 99\n"
	cfg, _ := loadScoped(t, user, project)
	g := cfg.Sift.Garak
	if g.Python != "/venv/garak/bin/python" || !slices.Equal(g.Scope, []string{"127.0.0.1", "*.staging.example.com"}) || g.ParallelRequestsOr() != 6 || g.KeyEnv() != "TARGET_LLM_KEY" {
		t.Fatalf("project changed the Garak settings: %+v", g)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.garak") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	if got := ScanScopeKey("garak_scan"); got != "sift.garak.scope" {
		t.Fatalf("ScanScopeKey = %q", got)
	}
	if got := cfg.Sift.ScanScope("garak_scan"); got == nil || !slices.Equal(*got, g.Scope) {
		t.Fatalf("ScanScope = %v", got)
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.Garak.Scope, g.Scope) || again.Sift.Garak.Python != g.Python || again.Sift.Garak.APIKeyEnv != "TARGET_LLM_KEY" || again.Sift.Garak.ParallelRequests != 6 {
		t.Fatalf("rewrite lost [sift.garak]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.garak]") {
		t.Error("project scope rendered [sift.garak]")
	}
	if (GarakConfig{}).KeyEnv() != "SIFT_GARAK_API_KEY" || (GarakConfig{}).ParallelRequestsOr() != 4 || (GarakConfig{ParallelRequests: 99}).ParallelRequestsOr() != 16 {
		t.Error("GarakConfig defaults or cap failed")
	}
}

// A cloned repository cannot add targets to what sqli_check may reach.
func TestSqliScopeIsUserOnlyAndSurvivesARewrite(t *testing.T) {
	user := "[sift.sqli]\nscope = [\"10.40.0.0/24\"]\nrate_limit = 20\n"
	project := "[sift.sqli]\nscope = [\"0.0.0.0/0\"]\nrate_limit = 9999\n"
	cfg, _ := loadScoped(t, user, project)
	s := cfg.Sift.Sqli
	if !slices.Equal(s.Scope, []string{"10.40.0.0/24"}) || s.RateLimitOr() != 20 {
		t.Fatalf("project widened the SQLi scope: %+v", s)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.sqli") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.Sqli.Scope, s.Scope) || again.Sift.Sqli.RateLimit != 20 {
		t.Fatalf("rewrite lost [sift.sqli]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.sqli]") {
		t.Error("project scope rendered [sift.sqli]")
	}
	none, _ := loadScoped(t, "", project)
	if len(none.Sift.Sqli.Scope) != 0 || none.Sift.Sqli.RateLimitOr() != 5 {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Sqli)
	}
	if (SqliConfig{RateLimit: 9999}).RateLimitOr() != 100 {
		t.Error("rate limit is not capped")
	}
}

// The per-target scan limit decides how hard a target is hit, so a project file cannot raise it.
func TestEngagementTargetCapIsUserOnlyAndSurvivesARewrite(t *testing.T) {
	user := "[sift.engagement]\nself_owned = true\nmax_per_target = 3\n"
	project := "[sift.engagement]\nmax_per_target = 16\n"
	cfg, _ := loadScoped(t, user, project)
	if got := cfg.Sift.Engagement.MaxPerTarget; got != 3 {
		t.Fatalf("a project file changed the limit to %d", got)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.engagement") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); again.Sift.Engagement.MaxPerTarget != 3 {
		t.Fatalf("a rewrite lost max_per_target:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "max_per_target") {
		t.Error("project scope rendered max_per_target")
	}
	if none, _ := loadScoped(t, "", project); none.Sift.Engagement.MaxPerTarget != 0 {
		t.Errorf("only a project file still set the limit: %d", none.Sift.Engagement.MaxPerTarget)
	}
}

func TestZapScopeIsUserOnlyAndSurvivesARewrite(t *testing.T) {
	user := "[sift.zap]\nscope = [\"10.50.0.0/24\"]\nrate_limit = 20\nmemory = \"4g\"\n"
	project := "[sift.zap]\nscope = [\"0.0.0.0/0\"]\nrate_limit = 9999\nmemory = \"64g\"\n"
	cfg, _ := loadScoped(t, user, project)
	z := cfg.Sift.Zap
	if !slices.Equal(z.Scope, []string{"10.50.0.0/24"}) || z.RateLimitOr() != 20 || z.MemoryOr() != "4g" {
		t.Fatalf("project widened the ZAP scope: %+v", z)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.zap") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.Zap.Scope, z.Scope) || again.Sift.Zap.RateLimit != 20 || again.Sift.Zap.Memory != "4g" {
		t.Fatalf("rewrite lost [sift.zap]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.zap]") {
		t.Error("project scope rendered [sift.zap]")
	}
	none, _ := loadScoped(t, "", project)
	if len(none.Sift.Zap.Scope) != 0 || none.Sift.Zap.RateLimitOr() != 10 || none.Sift.Zap.MemoryOr() != "2g" {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Zap)
	}
	if (ZapConfig{RateLimit: 9999}).RateLimitOr() != 100 {
		t.Error("rate limit is not capped")
	}
}

func TestNetProbeConfigIsUserOnlyAndSurvivesARewrite(t *testing.T) {
	user := "[sift.netprobe]\nscope = [\"10.50.0.0/24\"]\nrate_limit = 20\nresolver = \"9.9.9.9:53\"\nhost_network = true\n"
	project := "[sift.netprobe]\nscope = [\"0.0.0.0/0\"]\nrate_limit = 9999\nresolver = \"6.6.6.6\"\nhost_network = false\n"
	cfg, _ := loadScoped(t, user, project)
	n := cfg.Sift.NetProbe
	if !slices.Equal(n.Scope, []string{"10.50.0.0/24"}) || n.RateLimitOr() != 20 || n.Resolver != "9.9.9.9:53" || !n.HostNetwork {
		t.Fatalf("project changed net_probe's settings: %+v", n)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.netprobe") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	if again, _ := loadScoped(t, out, ""); !slices.Equal(again.Sift.NetProbe.Scope, n.Scope) || again.Sift.NetProbe.RateLimit != 20 || again.Sift.NetProbe.Resolver != "9.9.9.9:53" || !again.Sift.NetProbe.HostNetwork {
		t.Fatalf("rewrite lost [sift.netprobe]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.netprobe]") {
		t.Error("project scope rendered [sift.netprobe]")
	}
	none, _ := loadScoped(t, "", project)
	if len(none.Sift.NetProbe.Scope) != 0 || none.Sift.NetProbe.RateLimitOr() != 10 || none.Sift.NetProbe.Resolver != "" || none.Sift.NetProbe.HostNetwork {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.NetProbe)
	}
	if (NetProbeConfig{RateLimit: 9999}).RateLimitOr() != 100 {
		t.Error("rate limit is not capped")
	}
	if cfg.Sift.ScanScope("net_probe") == nil {
		t.Error("net_probe has no scope list, so always-allow could not record a target")
	}
}

// The key shown on an approval card must be the real section: a scanner's scope
// list is written under it, & it is the one a person edits.
func TestScanScopeKeyNamesTheSectionTheScopeIsSavedUnder(t *testing.T) {
	for scanner := range scanScopeSections {
		cfg := Default()
		scope := cfg.Sift.ScanScope(scanner)
		if scope == nil {
			t.Fatalf("%s has a key but no scope list", scanner)
		}
		*scope = []string{"10.9.8.7"}
		out := RenderTOMLForScope(cfg, RenderScopeUser)
		section := strings.TrimSuffix(strings.TrimPrefix(ScanScopeKey(scanner), "sift."), ".scope")
		if !strings.Contains(out, "[sift."+section+"]") || !strings.Contains(out, "10.9.8.7") {
			t.Errorf("%s: scope not saved under [sift.%s]:\n%s", scanner, section, out)
		}
	}
	if ScanScopeKey("nornir_get") != "" || (&SiftConfig{}).ScanScope("nornir_get") != nil {
		t.Error("a tool without a scan scope has a key")
	}
}
