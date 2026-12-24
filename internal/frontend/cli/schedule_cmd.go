package cli

import (
	"fmt"
	"os"

	"reasonix/internal/base/i18n"
	"reasonix/internal/frontend/schedulerun"
)

// readsLanguageFromConfig says whether the command may read configuration for
// the UI language before it runs. The scheduled-run child reads no file of the
// current directory at all.
func readsLanguageFromConfig(cmd string, doctorRepair bool) bool {
	return !doctorRepair && cmd != "schedule"
}

// unknownCommand is the fallthrough of the command switch: the internal commands
// that are not listed in usage, then the usage error.
func unknownCommand(cmd string, rest []string) int {
	if cmd == "schedule" {
		return scheduleCommand(rest)
	}
	if cmd == "sandbox" {
		return sandboxCommand(rest)
	}
	if cmd == "batfish" {
		return batfishCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "nuclei" {
		return nucleiCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "engagement" {
		return engagementCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "nmap" {
		return nmapCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "sqli" {
		return sqliCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "ffuf" {
		return ffufCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "zap" {
		return zapCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "netprobe" {
		return netprobeCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "nornir" {
		return nornirCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "intel" {
		return intelCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "volatility" {
		return volatilityCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "disk" {
		return diskCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "cloud" {
		return cloudCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "garak" {
		return garakCommand(rest, os.Stdout, os.Stderr)
	}
	if cmd == "osint" {
		return osintCommand(rest, os.Stdout, os.Stderr)
	}
	fmt.Fprintf(os.Stderr, i18n.M.UnknownCommandFmt+"\n\n", cmd)
	usage()
	return 2
}

// scheduleCommand dispatches `reasonix schedule`. exec is the supervisor's own
// child entry, not a command a person types; the rest manage and tick schedules.
func scheduleCommand(args []string) int {
	if len(args) > 0 && args[0] == "exec" {
		return schedulerun.Exec(args[1:])
	}
	return scheduleManage(args, scheduleOS())
}
