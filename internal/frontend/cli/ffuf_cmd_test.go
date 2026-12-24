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

func TestFfufScopeAddListRemoveRoundTrip(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := ffufCommand([]string{"scope", "add", "10.40.0.7/24", "*.Web.Example.com"}, &out, &errb); code != 0 {
		t.Fatalf("add = %d: %s", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Ffuf.Scope; !slices.Equal(got, []string{"10.40.0.0/24", "*.web.example.com"}) {
		t.Fatalf("scope after add = %v", got)
	}
	out.Reset()
	ffufCommand([]string{"scope", "list"}, &out, &errb)
	if out.String() != "10.40.0.0/24\n*.web.example.com\n" {
		t.Fatalf("list = %q", out.String())
	}
	if code := ffufCommand([]string{"scope", "remove", "10.40.0.0/24"}, &out, &errb); code != 0 {
		t.Fatalf("remove = %d", code)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Ffuf.Scope; !slices.Equal(got, []string{"*.web.example.com"}) {
		t.Fatalf("scope after remove = %v", got)
	}
	if code := ffufCommand([]string{"scope", "add", "0.0.0.0/0"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "covers every address") {
		t.Fatalf("add 0.0.0.0/0 = %d %q", code, errb.String())
	}
	if code := ffufCommand([]string{"frobnicate"}, &out, &errb); code != 2 {
		t.Fatalf("unknown subcommand = %d", code)
	}
	status := renderFfufStatus(sift.FfufStatus{Path: "/usr/bin/ffuf", Version: "2.1.0"}, config.FfufConfig{Scope: []string{"*.web.example.com"}})
	for _, want := range []string{"/usr/bin/ffuf 2.1.0", "*.web.example.com", "30 requests/s"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
}
