// Command reasonix is a config- and plugin-driven coding agent CLI.
package main

import (
	"os"

	"reasonix/internal/base/netdns"
	"reasonix/internal/contract/provider"
	"reasonix/internal/frontend/cli"

	// Blank imports wire compile-time built-ins into their registries.
	_ "reasonix/internal/model/anthropic"
	_ "reasonix/internal/model/gemini"
	_ "reasonix/internal/model/openai"
	_ "reasonix/internal/model/responses"
	_ "reasonix/internal/tools/builtin"
)

// Build identity injected via -ldflags (see Makefile). version remains the
// single-line contract for `reasonix --version`; gitCommit/buildTimeUTC feed
// `reasonix version --verbose` / `--json` without embedding config paths.
var (
	version      = "dev"
	gitCommit    = ""
	buildTimeUTC = ""
)

// runCLI is the CLI entry; tests may stub it. Production routes through
// RunWithBuildInfo so ldflags metadata is available to version --verbose/--json.
var runCLI = func(args []string, buildVersion string) int {
	return cli.RunWithBuildInfo(args, cli.BuildInfo{
		Version:      buildVersion,
		GitCommit:    gitCommit,
		BuildTimeUTC: buildTimeUTC,
	})
}

// Name resolution before anything opens a socket. A CGO-free build cannot read a
// system whose DNS servers live outside a file — there is no `/etc/resolv.conf`
// to read and no cgo resolver in a static binary. A host is what reads a
// process's surroundings, so it parses them and hands them in; absent, this does
// nothing.
func init() {
	netdns.Install(netdns.Parse(os.Getenv(netdns.EnvVar)))
}

func main() {
	provider.SetClientVersion(version)
	os.Exit(runCLI(os.Args[1:], version))
}
