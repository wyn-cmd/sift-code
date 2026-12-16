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

func TestSqliScopeAddListRemoveRoundTrip(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := sqliCommand([]string{"scope", "add", "10.40.0.7/24", "*.Web.Example.com"}, &out, &errb); code != 0 {
		t.Fatalf("add = %d: %s", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Sqli.Scope; !slices.Equal(got, []string{"10.40.0.0/24", "*.web.example.com"}) {
		t.Fatalf("scope after add = %v", got)
	}
	out.Reset()
	sqliCommand([]string{"scope", "list"}, &out, &errb)
	if out.String() != "10.40.0.0/24\n*.web.example.com\n" {
		t.Fatalf("list = %q", out.String())
	}
	if code := sqliCommand([]string{"scope", "remove", "10.40.0.0/24"}, &out, &errb); code != 0 {
		t.Fatalf("remove = %d", code)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Sqli.Scope; !slices.Equal(got, []string{"*.web.example.com"}) {
		t.Fatalf("scope after remove = %v", got)
	}
	if code := sqliCommand([]string{"scope", "add", "0.0.0.0/0"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "covers every address") {
		t.Fatalf("add 0.0.0.0/0 = %d %q", code, errb.String())
	}
	if code := sqliCommand([]string{"frobnicate"}, &out, &errb); code != 2 {
		t.Fatalf("unknown subcommand = %d", code)
	}
	status := renderSqliStatus(sift.SqliStatus{Path: "/usr/bin/sqlmap", Version: "1.8#stable"}, config.SqliConfig{Scope: []string{"*.web.example.com"}})
	for _, want := range []string{"/usr/bin/sqlmap 1.8#stable", "*.web.example.com", "5 requests/s"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
}
