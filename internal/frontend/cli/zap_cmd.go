package cli

import (
	"fmt"
	"io"
	"os/exec"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

const zapUsage = "usage: sift-code zap <status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// zapCommand reports what web_crawl's ZAP backend sees & manages its scope.
// There is no standing service to stop: web_crawl runs ZAP once per call,
// never as a daemon, so unlike batfish there is no "zap stop".
func zapCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, zapUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return zapStatus(stdout)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: zapUsage, empty: "web_crawl scan scope is empty: every target is asked about",
			get: func(c *config.Config) *[]string { return &c.Sift.Zap.Scope },
		})
	}
	fmt.Fprintln(stderr, zapUsage)
	return 2
}

func zapStatus(stdout io.Writer) int {
	z := config.LoadForEdit(config.UserConfigPath()).Sift.Zap
	var b strings.Builder
	found := false
	for _, name := range []string{"zap-baseline.py", "zap-full-scan.py", "zap.sh", "owasp-zap"} {
		if path, err := exec.LookPath(name); err == nil {
			fmt.Fprintf(&b, "zap (PATH): %s\n", path)
			found = true
			break
		}
	}
	if !found {
		b.WriteString("zap (PATH): not found\n")
	}
	runtimeName, path, runtimeErr := sift.ProbeZapRuntime(z.Runtime)
	if runtimeErr != nil {
		b.WriteString("container runtime: none found (install podman or docker, or set [sift.zap] runtime)\n")
	} else {
		fmt.Fprintf(&b, "container runtime: %s (%s)\n", runtimeName, path)
	}
	scope := "empty (every target is asked about)"
	if len(z.Scope) > 0 {
		scope = strings.Join(z.Scope, ", ")
	}
	fmt.Fprintf(&b, "scope: %s\nrate limit: %d requests/s\nmemory: %s\n", scope, z.RateLimitOr(), z.MemoryOr())
	b.WriteString("every run is one-shot: web_crawl never leaves a ZAP process or container running between calls\n")
	if sandbox.Available() && sandbox.EgressSupported() {
		b.WriteString("network confinement (PATH backend): available\n")
	} else {
		b.WriteString("network confinement (PATH backend): unavailable on this host, so the PATH backend refuses to run\n")
	}
	if !found && runtimeErr != nil {
		b.WriteString("web_crawl falls back to its native crawler (no ZAP coverage, only header & cookie-flag audit)\n")
	}
	fmt.Fprint(stdout, b.String())
	if !found && runtimeErr != nil {
		return 1
	}
	return 0
}
