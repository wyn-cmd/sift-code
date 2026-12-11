package shellsafe

import (
	"slices"
	"strings"
)

// IsReadOnlyRemoteNetDiag reports whether cmd is a single, unchained,
// strictly read-only network diagnostic command suitable for remote SSH
// diagnostics in net-diag / sec-triage sessions.
//
// Any shell metacharacter, pipeline, redirection, command substitution, or
// newline is rejected outright.
func IsReadOnlyRemoteNetDiag(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	// Reject any shell chaining, piping, redirection, substitution, or multiline input.
	for _, bad := range []string{";", "&", "|", "`", "$(", "${", ">", "<", "\n", "\r", "\x00"} {
		if strings.Contains(trimmed, bad) {
			return false
		}
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	verb := strings.ToLower(fields[0])
	args := fields[1:]

	switch verb {
	case "ip":
		return isReadOnlyIPCommand(args)
	case "ss":
		for _, a := range args {
			if a == "-K" || a == "--kill" || strings.HasPrefix(a, "-K") {
				return false
			}
		}
		return true
	case "nft":
		return len(args) >= 2 && strings.ToLower(args[0]) == "list"
	case "iptables", "ip6tables":
		return isReadOnlyIPTables(args)
	case "wg":
		return len(args) >= 1 && strings.ToLower(args[0]) == "show"
	case "dig", "host", "nslookup", "traceroute", "traceroute6", "tracepath":
		return true
	case "ping", "ping6":
		// Require bounded count (-c) so remote ping never hangs indefinitely.
		return slices.Contains(args, "-c")
	case "mtr":
		// Require report mode (-r or --report) for non-interactive output.
		return slices.Contains(args, "-r") || slices.Contains(args, "--report")
	case "journalctl":
		for _, a := range args {
			low := strings.ToLower(a)
			if strings.HasPrefix(low, "--vacuum") || low == "--rotate" || low == "--flush" || low == "--relinquish-var" {
				return false
			}
		}
		return slices.Contains(args, "--no-pager")
	case "show":
		return isReadOnlyEnterpriseShow(args)
	default:
		return false
	}
}

func isReadOnlyIPCommand(args []string) bool {
	// Skip leading read-only flags like -4, -6, -br, -j, -s, -d, -o, -c.
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	if i >= len(args) {
		return false
	}
	obj := strings.ToLower(args[i])
	rest := args[i+1:]
	switch obj {
	case "addr", "address", "a", "route", "r", "neigh", "neighbour", "n", "link", "l", "rule", "ru", "vrf":
		if len(rest) == 0 {
			return true
		}
		action := strings.ToLower(rest[0])
		return action == "show" || action == "list" || action == "get"
	case "netns":
		return len(rest) == 1 && strings.ToLower(rest[0]) == "list"
	default:
		return false
	}
}

func isReadOnlyIPTables(args []string) bool {
	hasList := false
	for _, a := range args {
		switch a {
		case "-S", "--list-rules", "-L", "--list":
			hasList = true
		case "-A", "-D", "-I", "-R", "-F", "-Z", "-N", "-X", "-P", "-E",
			"--append", "--delete", "--insert", "--replace", "--flush", "--zero",
			"--new-chain", "--delete-chain", "--policy", "--rename-chain":
			return false
		}
	}
	return hasList
}

func isReadOnlyEnterpriseShow(args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.ToLower(args[0])
	allowedFirst := []string{
		"running-config", "startup-config", "configuration",
		"version", "interfaces", "interface", "ip", "ipv6",
		"bgp", "ospf", "isis", "route", "routes", "vrf",
		"access-lists", "arp", "mac", "lldp", "cdp", "vlan",
		"spanning-tree", "logging", "inventory", "environment",
	}
	return slices.Contains(allowedFirst, first)
}
