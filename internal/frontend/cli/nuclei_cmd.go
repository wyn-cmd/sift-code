package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

const nucleiUsage = "usage: sift-code nuclei <status|scope list|scope add ENTRY...|scope remove ENTRY...|update-templates>"

// nucleiCommand manages what nuclei_scan may reach and the templates it runs.
// Scope lives in the user's own config, which no project file can change.
func nucleiCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, nucleiUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return nucleiStatus(stdout)
	case "scope":
		return nucleiScope(args[1:], stdout, stderr)
	case "update-templates":
		return nucleiUpdateTemplates(stdout, stderr)
	}
	fmt.Fprintln(stderr, nucleiUsage)
	return 2
}

func nucleiScope(args []string, stdout, stderr io.Writer) int {
	return editScope(args, stdout, stderr, scopeList{
		usage: nucleiUsage, empty: "scan scope is empty: every target is asked about",
		get: func(c *config.Config) *[]string { return &c.Sift.Nuclei.Scope },
	})
}

// scopeList is one user-only scope list a scope subcommand edits.
type scopeList struct {
	usage, empty string
	get          func(*config.Config) *[]string
	// normalize checks one entry; nil means a host, address or CIDR.
	normalize func(string) (string, error)
}

func editScope(args []string, stdout, stderr io.Writer, s scopeList) int {
	if len(args) == 0 || args[0] == "list" {
		scope := *s.get(config.LoadForEdit(config.UserConfigPath()))
		if len(scope) == 0 {
			fmt.Fprintln(stdout, s.empty)
			return 0
		}
		for _, e := range scope {
			fmt.Fprintln(stdout, e)
		}
		return 0
	}
	op := args[0]
	if (op != "add" && op != "remove") || len(args) < 2 {
		fmt.Fprintln(stderr, s.usage)
		return 2
	}
	var entries []string
	for _, raw := range args[1:] {
		norm := s.normalize
		if norm == nil {
			norm = sift.NormalizeScopeEntry
		}
		e, err := norm(raw)
		if err != nil {
			fmt.Fprintln(stderr, "scope:", err)
			return 2
		}
		entries = append(entries, e)
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	scope := slices.Clone(*s.get(cfg))
	for _, e := range entries {
		i := slices.Index(scope, e)
		switch {
		case op == "add" && i < 0:
			scope = append(scope, e)
		case op == "remove" && i >= 0:
			scope = slices.Delete(scope, i, i+1)
		case op == "remove":
			fmt.Fprintf(stderr, "scope: %s is not in scope\n", e)
		}
	}
	*s.get(cfg) = scope
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "scope:", err)
		return 1
	}
	fmt.Fprintf(stdout, "scope (%s): %s\n", path, strings.Join(scope, ", "))
	return 0
}

func nucleiStatus(stdout io.Writer) int {
	n := config.LoadForEdit(config.UserConfigPath()).Sift.Nuclei
	st := sift.ProbeNuclei(context.Background(), sift.ResolveNucleiTemplatesDir(os.Getenv))
	fmt.Fprint(stdout, renderNucleiStatus(st, n))
	if st.Path == "" {
		return 1
	}
	return 0
}

func renderNucleiStatus(st sift.NucleiStatus, n config.NucleiConfig) string {
	var b strings.Builder
	if st.Path == "" {
		b.WriteString("nuclei: not installed (https://github.com/projectdiscovery/nuclei)\n")
	} else {
		fmt.Fprintf(&b, "nuclei: %s %s\n", st.Path, st.Version)
	}
	if st.TemplatesDir == "" {
		b.WriteString("templates: not installed; run: sift-code nuclei update-templates\n")
	} else {
		fmt.Fprintf(&b, "templates: %s, last changed %s\n", st.TemplatesDir, st.TemplatesAge)
	}
	scope := "empty (every target is asked about)"
	if len(n.Scope) > 0 {
		scope = strings.Join(n.Scope, ", ")
	}
	fmt.Fprintf(&b, "scope: %s\nrate limit: %d requests/s\n", scope, n.RateLimitOr())
	if sandbox.Available() && sandbox.EgressSupported() {
		b.WriteString("confinement: available (scans reach only the approved target)\n")
	} else {
		b.WriteString("confinement: unavailable on this host, so nuclei_scan refuses to run\n")
	}
	return b.String()
}

// nucleiUpdateTemplates runs nuclei's own template update. It downloads from
// GitHub, so it is a command the user types rather than one the agent runs.
func nucleiUpdateTemplates(stdout, stderr io.Writer) int {
	path, err := exec.LookPath("nuclei")
	if err != nil {
		fmt.Fprintln(stderr, "nuclei update-templates: nuclei is not installed on PATH")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-update-templates", "-nc")
	cmd.Stdout, cmd.Stderr, cmd.Env = stdout, stderr, os.Environ()
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(stderr, "nuclei update-templates:", err)
		return 1
	}
	return 0
}
