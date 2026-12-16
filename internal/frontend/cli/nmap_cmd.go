package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

const nmapUsage = "usage: sift-code nmap <status|network on|network off|scope list|scope add ENTRY...|scope remove ENTRY...>"

// nmapCommand manages what nmap_scan may reach. Scope lives in the user's own
// config, which no project file can change.
func nmapCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, nmapUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return nmapStatus(stdout)
	case "network":
		return nmapNetwork(args[1:], stdout, stderr)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: nmapUsage, empty: "scan scope is empty: every target is asked about",
			get: func(c *config.Config) *[]string { return &c.Sift.Nmap.Scope },
		})
	}
	fmt.Fprintln(stderr, nmapUsage)
	return 2
}

func nmapNetwork(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		fmt.Fprintln(stderr, nmapUsage)
		return 2
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Nmap.HostNetwork = args[0] == "on"
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "nmap:", err)
		return 1
	}
	if args[0] == "on" {
		fmt.Fprintln(stdout, "nmap_scan may use the host network for service/version detection & scripts. Its filesystem stays confined & only approved addresses are scanned, but the OS no longer stops a script reaching other hosts.")
	} else {
		fmt.Fprintln(stdout, "nmap_scan refuses service/version detection & scripts until host-network use is allowed again; a plain port scan still runs, confined through a SOCKS4 relay.")
	}
	return 0
}

func nmapStatus(stdout io.Writer) int {
	n := config.LoadForEdit(config.UserConfigPath()).Sift.Nmap
	path, _ := exec.LookPath("nmap")
	fmt.Fprint(stdout, renderNmapStatus(path, sift.ResolveNmapDataDir(os.Getenv), n))
	if path == "" {
		return 1
	}
	return 0
}

func renderNmapStatus(path, scriptDir string, n config.NmapConfig) string {
	var b strings.Builder
	if path == "" {
		b.WriteString("nmap: not installed (https://nmap.org)\n")
	} else {
		fmt.Fprintf(&b, "nmap: %s\n", path)
	}
	if scriptDir == "" {
		b.WriteString("scripts: no script database found (set NMAPDIR); only categories run, named scripts are refused\n")
	} else {
		fmt.Fprintf(&b, "scripts: %s\n", scriptDir)
	}
	scope := "empty (every target is asked about)"
	if len(n.Scope) > 0 {
		scope = strings.Join(n.Scope, ", ")
	}
	fmt.Fprintf(&b, "scope: %s\nrate limit: %d connection attempts/s\n", scope, n.RateLimitOr())
	b.WriteString("scan type: TCP connect (no raw packets, UDP or OS detection)\n")
	if n.HostNetwork {
		b.WriteString("host network: allowed (sift-code nmap network off to withdraw)\n")
	} else {
		b.WriteString("host network: not allowed, so service_version & scripts refuse to run (sift-code nmap network on); a plain port scan still runs, confined through a SOCKS4 relay\n")
	}
	if sandbox.Available() {
		b.WriteString("filesystem confinement: available\n")
	} else {
		b.WriteString("filesystem confinement: unavailable on this host, so nmap_scan refuses to run\n")
	}
	return b.String()
}
