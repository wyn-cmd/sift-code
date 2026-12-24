package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
)

const garakUsage = "usage: sift-code garak <setup|status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// garakPackages are the pinned packages setup installs into the isolated venv.
var garakPackages = []string{"garak==0.10.3.1"}

// garakCommand sets up and bounds garak_scan. Setup downloads from PyPI, so it
// is a command the user types rather than one the agent runs.
func garakCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, garakUsage)
		return 2
	}
	switch args[0] {
	case "setup":
		return garakSetup(stdout, stderr)
	case "status":
		fmt.Fprint(stdout, renderGarakStatus(config.LoadForEdit(config.UserConfigPath()).Sift.Garak, os.Getenv))
		return 0
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: garakUsage, empty: "garak scope is empty: every target asks a person before scanning",
			get: func(c *config.Config) *[]string { return &c.Sift.Garak.Scope },
		})
	}
	fmt.Fprintln(stderr, garakUsage)
	return 2
}

func garakSetup(stdout, stderr io.Writer) int {
	uv, err := exec.LookPath("uv")
	if err != nil {
		fmt.Fprintln(stderr, "garak setup: uv is not installed on PATH (https://docs.astral.sh/uv/)")
		return 1
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(stderr, "garak setup:", err)
		return 1
	}
	venv := filepath.Join(cache, "sift-code", "garak")
	python := filepath.Join(venv, "bin", "python")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	steps := [][]string{
		{"python", "install", "3.12"},
		{"venv", "--clear", "--python", "3.12", venv},
		append([]string{"pip", "install", "--python", python}, garakPackages...),
	}
	for _, step := range steps {
		fmt.Fprintf(stdout, "running: uv %v\n", step)
		cmd := exec.CommandContext(ctx, uv, step...)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(stderr, "garak setup:", err)
			return 1
		}
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Garak.Python = python
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "garak setup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "garak is set up: %s (saved to %s)\nnext: sift-code garak scope add <target host or CIDR>\n", python, path)
	return 0
}

func renderGarakStatus(g config.GarakConfig, getenv func(string) string) string {
	python := "not set up (run: sift-code garak setup)"
	if g.Python != "" {
		python = g.Python
		if _, err := os.Stat(g.Python); err != nil {
			python += " (missing; run: sift-code garak setup)"
		}
	}
	scope := "empty, so every target asks a person (sift-code garak scope add ...)"
	if len(g.Scope) > 0 {
		scope = fmt.Sprint(g.Scope)
	}
	keyEnv := g.KeyEnv()
	keyState := "unset"
	if getenv(keyEnv) != "" {
		keyState = "set"
	}
	confined := "available"
	if !sandbox.Available() || !sandbox.EgressSupported() {
		confined = "unavailable, so garak_scan refuses to run"
	}
	return fmt.Sprintf("garak python: %s\nscan scope: %s\nparallel requests: %d\napi key: %s %s\nsandbox: %s\n",
		python, scope, g.ParallelRequestsOr(), keyEnv, keyState, confined)
}
