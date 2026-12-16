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

const sqliUsage = "usage: sift-code sqli <status|scope list|scope add ENTRY...|scope remove ENTRY...>"

// sqliCommand manages what sqli_check may reach. Scope lives in the user's own
// config, which no project file can change.
func sqliCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, sqliUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return sqliStatus(stdout)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: sqliUsage, empty: "scan scope is empty: every target is asked about",
			get: func(c *config.Config) *[]string { return &c.Sift.Sqli.Scope },
		})
	}
	fmt.Fprintln(stderr, sqliUsage)
	return 2
}

func sqliStatus(stdout io.Writer) int {
	s := config.LoadForEdit(config.UserConfigPath()).Sift.Sqli
	st := sift.ProbeSqli(context.Background())
	fmt.Fprint(stdout, renderSqliStatus(st, s))
	if st.Path == "" {
		return 1
	}
	return 0
}

func renderSqliStatus(st sift.SqliStatus, s config.SqliConfig) string {
	var b strings.Builder
	if st.Path == "" {
		b.WriteString("sqlmap: not installed (https://sqlmap.org)\n")
	} else if st.Version != "" {
		fmt.Fprintf(&b, "sqlmap: %s %s\n", st.Path, st.Version)
	} else {
		fmt.Fprintf(&b, "sqlmap: %s\n", st.Path)
	}
	scope := "empty (every target is asked about)"
	if len(s.Scope) > 0 {
		scope = strings.Join(s.Scope, ", ")
	}
	fmt.Fprintf(&b, "scope: %s\nrate limit: %d requests/s\n", scope, s.RateLimitOr())
	if sandbox.Available() && sandbox.EgressSupported() {
		b.WriteString("confinement: available (tests reach only the approved target)\n")
	} else {
		b.WriteString("confinement: unavailable on this host, so sqli_check refuses to run\n")
	}
	return b.String()
}
