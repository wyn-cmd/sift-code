package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

func runCloudCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cloudCommand(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCloudScopeTakesAccountIDsOnly(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	if code, out, _ := runCloudCmd(t, "scope", "list"); code != 0 || !strings.Contains(out, "prowler_scan scope is empty") {
		t.Fatalf("empty scope: %d %q", code, out)
	}
	if code, _, e := runCloudCmd(t, "scope", "add", "123456789012", "AWS:210987654321"); code != 0 {
		t.Fatalf("scope add: %d %s", code, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Cloud.Scope; !slices.Equal(got, []string{"aws:123456789012", "aws:210987654321"}) {
		t.Fatalf("saved scope = %v", got)
	}
	for _, bad := range []string{"example.com", "10.0.0.0/8", "12345", "*.amazonaws.com"} {
		if code, _, _ := runCloudCmd(t, "scope", "add", bad); code != 2 {
			t.Errorf("scope entry %q was accepted (exit %d)", bad, code)
		}
	}
	if code, _, _ := runCloudCmd(t, "scope", "remove", "123456789012"); code != 0 {
		t.Error("scope remove failed")
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Cloud.Scope; !slices.Equal(got, []string{"aws:210987654321"}) {
		t.Errorf("after remove = %v", got)
	}
}

func TestCloudCommandRejectsUnknownVerbs(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"scope", "add"}} {
		if code, _, _ := runCloudCmd(t, args...); code != 2 {
			t.Errorf("%v exit %d, want 2", args, code)
		}
	}
	t.Setenv("PATH", testenv.TempDir(t))
	if code, _, e := runCloudCmd(t, "pull", "--root", testenv.TempDir(t)); code != 1 || !strings.Contains(e, "cloud pull:") {
		t.Errorf("pull with no runtime: code=%d stderr=%q", code, e)
	}
}

// Status names the credential variables & whether each is set; it never prints a value.
func TestCloudStatusNamesCredentialVariablesWithoutTheirValues(t *testing.T) {
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	t.Setenv("SIFT_AWS_ACCESS_KEY_ID", "AKIAEXAMPLEKEY123456")
	t.Setenv("SIFT_AWS_SECRET_ACCESS_KEY", secret)
	got := renderCloudStatus(sift.CloudStatus{Runtime: "podman", Image: sift.CloudDefaultImage, Region: "us-east-1", Memory: "4g", CPUs: "2"}, config.CloudConfig{Scope: []string{"aws:123456789012"}}, ".")
	for _, want := range []string{"runtime podman", "4g RAM / 2 CPUs", "default region us-east-1", "(present=false)", "sift-code cloud pull", "3.4 GB",
		"SIFT_AWS_ACCESS_KEY_ID set", "SIFT_AWS_SECRET_ACCESS_KEY set", "SIFT_AWS_SESSION_TOKEN not set", "scope: aws:123456789012"} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, secret) || strings.Contains(got, "AKIAEXAMPLEKEY123456") {
		t.Errorf("status printed a credential value:\n%s", got)
	}
	ready := renderCloudStatus(sift.CloudStatus{Runtime: "podman", ImagePresent: true}, config.CloudConfig{}, ".")
	if strings.Contains(ready, "next:") || !strings.Contains(ready, "scope: empty") {
		t.Errorf("ready setup = %q", ready)
	}
	if bad := renderCloudStatus(sift.CloudStatus{Err: sift.ErrCloudNoRuntime}, config.CloudConfig{}, "."); !strings.Contains(bad, "runtime none found") || !strings.Contains(bad, "problem:") {
		t.Errorf("no runtime = %q", bad)
	}
}
