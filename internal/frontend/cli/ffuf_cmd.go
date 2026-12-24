package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

const ffufUsage = "usage: sift-code ffuf <status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// ffufCommand manages what ffuf_fuzz may reach. Scope lives in the user's own
// config, which no project file can change.
func ffufCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, ffufUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return ffufStatus(stdout)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: ffufUsage, empty: "scan scope is empty: every target is asked about",
			get: func(c *config.Config) *[]string { return &c.Sift.Ffuf.Scope },
		})
	}
	fmt.Fprintln(stderr, ffufUsage)
	return 2
}

func ffufStatus(stdout io.Writer) int {
	s := config.LoadForEdit(config.UserConfigPath()).Sift.Ffuf
	st := sift.ProbeFfuf(context.Background())
	fmt.Fprint(stdout, renderFfufStatus(st, s))
	if st.Path == "" {
		return 1
	}
	return 0
}

func renderFfufStatus(st sift.FfufStatus, s config.FfufConfig) string {
	var b strings.Builder
	if st.Path == "" {
		b.WriteString("ffuf: not installed (https://github.com/ffuf/ffuf)\n")
	} else if st.Version != "" {
		fmt.Fprintf(&b, "ffuf: %s %s\n", st.Path, st.Version)
	} else {
		fmt.Fprintf(&b, "ffuf: %s\n", st.Path)
	}
	scope := "empty (every target is asked about)"
	if len(s.Scope) > 0 {
		scope = strings.Join(s.Scope, ", ")
	}
	fmt.Fprintf(&b, "scope: %s\nrate limit: %d requests/s\n", scope, s.RateLimitOr())
	if sandbox.Available() && sandbox.EgressSupported() {
		b.WriteString("confinement: available (fuzzing reaches only the approved target)\n")
	} else {
		b.WriteString("confinement: unavailable on this host, so ffuf_fuzz refuses to run\n")
	}
	return b.String()
}
