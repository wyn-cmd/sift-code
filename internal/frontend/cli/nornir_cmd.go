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

const nornirUsage = "usage: sift-code nornir <setup|status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// nornirPackages are the pinned versions setup installs.
var nornirPackages = []string{"nornir==3.6.1", "nornir-napalm==0.6.0", "napalm==5.2.0"}

// nornirCommand sets up and bounds the Nornir device tools. Setup downloads from
// PyPI, so it is a command the user types rather than one the agent runs.
func nornirCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, nornirUsage)
		return 2
	}
	switch args[0] {
	case "setup":
		return nornirSetup(stdout, stderr)
	case "status":
		fmt.Fprint(stdout, renderNornirStatus(config.LoadForEdit(config.UserConfigPath()).Sift.Nornir, os.Getenv))
		return 0
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: nornirUsage, empty: "device scope is empty: the Nornir tools reach no device",
			get: func(c *config.Config) *[]string { return &c.Sift.Nornir.Scope },
		})
	}
	fmt.Fprintln(stderr, nornirUsage)
	return 2
}

func nornirSetup(stdout, stderr io.Writer) int {
	uv, err := exec.LookPath("uv")
	if err != nil {
		fmt.Fprintln(stderr, "nornir setup: uv is not installed on PATH (https://docs.astral.sh/uv/)")
		return 1
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(stderr, "nornir setup:", err)
		return 1
	}
	venv := filepath.Join(cache, "sift-code", "nornir")
	python := filepath.Join(venv, "bin", "python")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	// An explicit install is allowed even where python-downloads = "manual".
	steps := [][]string{
		{"python", "install", "3.12"},
		{"venv", "--clear", "--python", "3.12", venv},
		append([]string{"pip", "install", "--python", python}, nornirPackages...),
	}
	for _, step := range steps {
		fmt.Fprintf(stdout, "running: uv %v\n", step)
		cmd := exec.CommandContext(ctx, uv, step...)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(stderr, "nornir setup:", err)
			return 1
		}
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Nornir.Python = python
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "nornir setup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "nornir is set up: %s (saved to %s)\nnext: sift-code nornir scope add <device range>\n", python, path)
	return 0
}

func renderNornirStatus(n config.NornirConfig, getenv func(string) string) string {
	python := "not set up (run: sift-code nornir setup)"
	if n.Python != "" {
		python = n.Python
		if _, err := os.Stat(n.Python); err != nil {
			python += " (missing; run: sift-code nornir setup)"
		}
	}
	scope := "empty, so no device is reachable (sift-code nornir scope add ...)"
	if len(n.Scope) > 0 {
		scope = fmt.Sprint(n.Scope)
	}
	user, pass, secret := n.CredentialEnvs()
	set := func(k string) string {
		if getenv(k) != "" {
			return "set"
		}
		return "unset"
	}
	confined := "available"
	if !sandbox.Available() {
		confined = "unavailable, so the Nornir tools refuse to run"
	}
	return fmt.Sprintf("nornir python: %s\ndevice scope: %s\ncredentials: %s %s, %s %s, %s %s (optional)\nsandbox: %s\n",
		python, scope, user, set(user), pass, set(pass), secret, set(secret), confined)
}
