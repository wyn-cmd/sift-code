package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func TestGarakScopeAddListRemoveRoundTrip(t *testing.T) {
	t.Setenv("HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := garakCommand([]string{"scope", "add", "127.0.0.1", "*.Staging.Example.com"}, &out, &errb); code != 0 {
		t.Fatalf("add failed (%d): %s", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Garak.Scope; !slices.Equal(got, []string{"127.0.0.1", "*.staging.example.com"}) {
		t.Fatalf("saved scope = %v", got)
	}
	out.Reset()
	if code := garakCommand([]string{"scope", "list"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "*.staging.example.com") {
		t.Fatalf("list (%d) = %q", code, out.String())
	}
	if code := garakCommand([]string{"scope", "remove", "127.0.0.1"}, &out, &errb); code != 0 {
		t.Fatalf("remove failed (%d): %s", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Garak.Scope; !slices.Equal(got, []string{"*.staging.example.com"}) {
		t.Fatalf("after remove = %v", got)
	}
}

func TestGarakStatusRendersState(t *testing.T) {
	st := renderGarakStatus(config.GarakConfig{
		Scope:            []string{"127.0.0.1"},
		ParallelRequests: 6,
	}, func(k string) string {
		if k == "SIFT_GARAK_API_KEY" {
			return "set-val"
		}
		return ""
	})
	for _, want := range []string{"not set up (run: sift-code garak setup)", "[127.0.0.1]", "parallel requests: 6", "SIFT_GARAK_API_KEY set"} {
		if !strings.Contains(st, want) {
			t.Errorf("status missing %q:\n%s", want, st)
		}
	}
}
