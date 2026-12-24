package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"

	"reasonix/internal/contract/config"
)

const osintUsage = "usage: sift-code osint <status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// osintCommand manages [sift.osint] scope and reports readiness of optional external recon tools & API keys.
func osintCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, osintUsage)
		return 2
	}
	switch args[0] {
	case "status":
		fmt.Fprint(stdout, renderOsintStatus(config.LoadForEdit(config.UserConfigPath()).Sift.Osint, os.Getenv))
		return 0
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: osintUsage, empty: "osint scope is empty: every target asks a person before enumerating",
			get: func(c *config.Config) *[]string { return &c.Sift.Osint.Scope },
		})
	}
	fmt.Fprintln(stderr, osintUsage)
	return 2
}

func renderOsintStatus(o config.OsintConfig, getenv func(string) string) string {
	scope := "empty, so every target asks a person (sift-code osint scope add ...)"
	if len(o.Scope) > 0 {
		scope = fmt.Sprint(o.Scope)
	}
	subfinder := "not found on PATH (optional for subfinder_scan)"
	if p, err := exec.LookPath("subfinder"); err == nil {
		subfinder = p
	}
	shodanEnv, censysEnv, githubEnv, stEnv := o.KeyEnvs()
	keyState := func(env string) string {
		if getenv(env) != "" {
			return env + "=set"
		}
		return env + "=unset"
	}
	return fmt.Sprintf("osint scope: %s\nrate limit: %d req/s\nsubfinder: %s\napi keys: %s, %s, %s, %s\n",
		scope, o.RateLimitOr(), subfinder,
		keyState(shodanEnv), keyState(censysEnv), keyState(githubEnv), keyState(stEnv))
}
