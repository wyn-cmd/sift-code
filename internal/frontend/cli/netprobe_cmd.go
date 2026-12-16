package cli

import (
	"fmt"
	"io"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

const netprobeUsage = "usage: sift-code netprobe <status|network on|network off|scope list|scope add ENTRY...|scope remove ENTRY...|resolver IP[:PORT]|resolver clear>"

// netprobeCommand reports what net_probe will use & manages its scope &
// resolver. Nothing runs in the background, so there is nothing to stop.
func netprobeCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, netprobeUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return netprobeStatus(stdout)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: netprobeUsage, empty: "net_probe scan scope is empty: every target is asked about",
			get: func(c *config.Config) *[]string { return &c.Sift.NetProbe.Scope },
		})
	case "resolver":
		return netprobeResolver(args[1:], stdout, stderr)
	case "network":
		return netprobeNetwork(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, netprobeUsage)
	return 2
}

func netprobeStatus(stdout io.Writer) int {
	n := config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe
	scope := "empty (every target is asked about)"
	if len(n.Scope) > 0 {
		scope = strings.Join(n.Scope, ", ")
	}
	resolver := n.Resolver
	if resolver == "" {
		if sys, err := sift.SystemResolver(); err == nil {
			resolver = sys + " (this host's)"
		} else {
			resolver = "none: dns checks need one (sift-code netprobe resolver IP)"
		}
	}
	fmt.Fprintf(stdout, "scope: %s\nrate limit: %d probes/s\ndns resolver: %s\n", scope, n.RateLimitOr(), resolver)
	if n.HostNetwork {
		fmt.Fprintln(stdout, "host network: allowed (ICMP, traceroute and mtr may run; sift-code netprobe network off to withdraw)")
	} else {
		fmt.Fprintln(stdout, "host network: not allowed, so icmp, traceroute and mtr refuse to run (sift-code netprobe network on); tls, dns, tcp_ping, axfr, rpki and bgp still run")
	}
	return 0
}

func netprobeNetwork(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		fmt.Fprintln(stderr, netprobeUsage)
		return 2
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.NetProbe.HostNetwork = args[0] == "on"
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "netprobe:", err)
		return 1
	}
	if args[0] == "on" {
		fmt.Fprintln(stdout, "net_probe may use the host network for ICMP ping, traceroute and mtr. Its filesystem stays confined & only approved addresses are probed; private LAN ranges work when added to scope (e.g. sift-code netprobe scope add 192.168.0.0/16). The OS sandbox no longer stops those binaries reaching other hosts.")
	} else {
		fmt.Fprintln(stdout, "net_probe refuses icmp, traceroute and mtr until host-network use is allowed again; tls, dns, tcp_ping, axfr, rpki and bgp still run.")
	}
	return 0
}

func netprobeResolver(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, netprobeUsage)
		return 2
	}
	value := args[0]
	if value == "clear" {
		value = ""
	}
	norm, err := sift.NormalizeResolver(value)
	if err != nil {
		fmt.Fprintln(stderr, "netprobe:", err)
		return 2
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.NetProbe.Resolver = norm
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "netprobe:", err)
		return 1
	}
	if norm == "" {
		fmt.Fprintln(stdout, "dns resolver cleared: dns checks use this host's own")
		return 0
	}
	fmt.Fprintln(stdout, "dns resolver set to", norm)
	return 0
}
