package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func TestNucleiScopeAddListRemoveRoundTrip(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := nucleiCommand([]string{"scope", "add", "10.20.0.7/24", "*.Staging.Example.com"}, &out, &errb); code != 0 {
		t.Fatalf("add = %d: %s", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Nuclei.Scope; !slices.Equal(got, []string{"10.20.0.0/24", "*.staging.example.com"}) {
		t.Fatalf("scope after add = %v", got)
	}
	out.Reset()
	nucleiCommand([]string{"scope", "list"}, &out, &errb)
	if out.String() != "10.20.0.0/24\n*.staging.example.com\n" {
		t.Fatalf("list = %q", out.String())
	}
	if code := nucleiCommand([]string{"scope", "remove", "10.20.0.0/24"}, &out, &errb); code != 0 {
		t.Fatalf("remove = %d", code)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Nuclei.Scope; !slices.Equal(got, []string{"*.staging.example.com"}) {
		t.Fatalf("scope after remove = %v", got)
	}
}

func TestNucleiScopeRefusesEntriesThatCoverEverything(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := nucleiCommand([]string{"scope", "add", "0.0.0.0/0"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "covers every address") {
		t.Fatalf("add 0.0.0.0/0 = %d %q", code, errb.String())
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Nuclei.Scope; len(got) != 0 {
		t.Fatalf("a refused entry was saved: %v", got)
	}
	if code := nucleiCommand([]string{"frobnicate"}, &out, &errb); code != 2 {
		t.Fatalf("unknown subcommand = %d", code)
	}
}

func TestNornirScopeIsItsOwnList(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := nornirCommand([]string{"scope", "add", "10.30.0.0/24"}, &out, &errb); code != 0 {
		t.Fatalf("add = %d: %s", code, errb.String())
	}
	cfg := config.LoadForEdit(config.UserConfigPath())
	if !slices.Equal(cfg.Sift.Nornir.Scope, []string{"10.30.0.0/24"}) || len(cfg.Sift.Nuclei.Scope) != 0 {
		t.Fatalf("scopes = nornir %v nuclei %v", cfg.Sift.Nornir.Scope, cfg.Sift.Nuclei.Scope)
	}
	status := renderNornirStatus(cfg.Sift.Nornir, func(k string) string {
		if k == "SIFT_NORNIR_USERNAME" {
			return "netops"
		}
		return ""
	})
	for _, want := range []string{"not set up (run: sift-code nornir setup)", "[10.30.0.0/24]", "SIFT_NORNIR_USERNAME set", "SIFT_NORNIR_PASSWORD unset"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
}
