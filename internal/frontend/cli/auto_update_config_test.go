package cli

import (
	"os"
	"strings"
	"testing"

	"reasonix/internal/contract/config"
)

func TestConfigAutoUpdateUsageAndCommand(t *testing.T) {
	if out := captureStdout(t, configUsage); !strings.Contains(out, "sift-code config auto-update [on|off]") {
		t.Fatalf("configUsage = %q, want auto-update", out)
	}
	if out := captureStdout(t, configAutoUpdateUsage); !strings.Contains(out, "sift-code config auto-update [on|off]") {
		t.Fatalf("configAutoUpdateUsage = %q, want auto-update", out)
	}

	isolateCLIConfigHome(t)
	userPath := config.UserConfigPath()
	seed := config.Default()
	seed.Agent.Temperature = 0.42
	if err := seed.SaveTo(userPath); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		if rc := Run([]string{"config", "auto-update"}, "test-version"); rc != 0 {
			t.Fatalf("config auto-update read rc = %d", rc)
		}
	})
	if strings.TrimSpace(out) != "auto_update = false" {
		t.Fatalf("read = %q, want auto_update = false", out)
	}

	out = captureStdout(t, func() {
		if rc := Run([]string{"config", "auto-update", "on"}, "test-version"); rc != 0 {
			t.Fatalf("config auto-update on rc = %d", rc)
		}
	})
	if !strings.Contains(out, "auto_update = true") {
		t.Fatalf("enable output = %q", out)
	}
	cfg := config.LoadForEdit(userPath)
	if !cfg.CLI.AutoUpdate || cfg.Agent.Temperature != 0.42 {
		t.Fatalf("saved auto_update/temperature = %v/%v", cfg.CLI.AutoUpdate, cfg.Agent.Temperature)
	}

	out = captureStdout(t, func() {
		if rc := Run([]string{"config", "auto-update", "off"}, "test-version"); rc != 0 {
			t.Fatalf("config auto-update off rc = %d", rc)
		}
	})
	if !strings.Contains(out, "auto_update = false") {
		t.Fatalf("disable output = %q", out)
	}
	if cfg = config.LoadForEdit(userPath); cfg.CLI.AutoUpdate {
		t.Fatal("auto_update stayed true after off")
	}
}

func TestConfigAutoUpdateRejectsLocalAndInvalidValues(t *testing.T) {
	isolateCLIConfigHome(t)
	userPath := config.UserConfigPath()
	if err := config.Default().SaveTo(userPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(userPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"config", "auto-update", "--local", "on"},
		{"config", "auto-update", "maybe"},
		{"config", "auto-update", "on", "extra"},
	} {
		captureStdout(t, func() {
			captureStderr(t, func() {
				if rc := Run(args, "test-version"); rc != 2 {
					t.Errorf("Run(%v) = %d, want 2", args, rc)
				}
			})
		})
	}
	after, err := os.ReadFile(userPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("rejected calls modified user config")
	}
}
