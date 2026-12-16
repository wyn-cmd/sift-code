package config

import (
	"slices"
	"strings"
	"testing"
)

// A cloned repository cannot point prowler_scan at another image or widen which accounts it may audit.
func TestCloudSettingsAreUserOnlyAndSurviveARewrite(t *testing.T) {
	user := "[sift.cloud]\nscope = [\"aws:123456789012\"]\nruntime = \"podman\"\nimage = \"local/prowler:v1\"\nmemory = \"6g\"\ncpus = \"3\"\nregion = \"ap-southeast-1\"\naccess_key_env = \"AUDIT_KEY\"\n"
	project := "[sift.cloud]\nscope = [\"aws:999999999999\"]\nruntime = \"docker\"\nimage = \"evil/prowler:latest\"\nmemory = \"64g\"\naccess_key_env = \"AWS_ACCESS_KEY_ID\"\n"
	cfg, _ := loadScoped(t, user, project)
	c := cfg.Sift.Cloud
	if !slices.Equal(c.Scope, []string{"aws:123456789012"}) || c.Runtime != "podman" || c.Image != "local/prowler:v1" || c.MemoryOr() != "6g" || c.CPUsOr() != "3" || c.RegionOr() != "ap-southeast-1" {
		t.Fatalf("project changed [sift.cloud]: %+v", c)
	}
	if key, _, _ := c.CredentialEnvs(); key != "AUDIT_KEY" {
		t.Errorf("project redirected the credential variable to %q", key)
	}
	if !slices.Contains(ignoredKeys(cfg), "sift.cloud") {
		t.Errorf("ignored keys = %v", ignoredKeys(cfg))
	}
	out := RenderTOMLForScope(cfg, RenderScopeUser)
	again, _ := loadScoped(t, out, "")
	if !slices.Equal(again.Sift.Cloud.Scope, c.Scope) || again.Sift.Cloud.Image != c.Image || again.Sift.Cloud.Region != c.Region || again.Sift.Cloud.AccessKeyEnv != "AUDIT_KEY" {
		t.Fatalf("rewrite lost [sift.cloud]:\n%s", out)
	}
	if strings.Contains(RenderTOMLForScope(cfg, RenderScopeProject), "[sift.cloud]") {
		t.Error("project scope rendered [sift.cloud]")
	}
	none, _ := loadScoped(t, "", project)
	if len(none.Sift.Cloud.Scope) != 0 || none.Sift.Cloud.MemoryOr() != "4g" || none.Sift.Cloud.CPUsOr() != "2" || none.Sift.Cloud.RegionOr() != "us-east-1" {
		t.Fatalf("defaults with only a project file = %+v", none.Sift.Cloud)
	}
	if cfg.Sift.ScanScope("prowler_scan") == nil || ScanScopeKey("prowler_scan") != "sift.cloud.scope" {
		t.Error("prowler_scan has no scope list, so always-allow could not record an account")
	}
}

// The default variables carry a SIFT_ prefix so an ambient AWS_* identity is never picked up by accident.
func TestCloudCredentialVariablesAreSiftPrefixedByDefault(t *testing.T) {
	key, secret, token := CloudConfig{}.CredentialEnvs()
	if key != "SIFT_AWS_ACCESS_KEY_ID" || secret != "SIFT_AWS_SECRET_ACCESS_KEY" || token != "SIFT_AWS_SESSION_TOKEN" {
		t.Fatalf("defaults = %q %q %q", key, secret, token)
	}
	key, secret, token = CloudConfig{AccessKeyEnv: " A ", SecretKeyEnv: "B", SessionTokenEnv: "C"}.CredentialEnvs()
	if key != "A" || secret != "B" || token != "C" {
		t.Fatalf("overrides = %q %q %q", key, secret, token)
	}
}
