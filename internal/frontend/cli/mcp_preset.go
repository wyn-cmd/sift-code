package cli

import (
	"fmt"
	"os"
	"strings"

	"reasonix/internal/ext/mcpsetup"
)

// mcpAddPresetCLI installs a declared preset via "--preset <name> [--as <server>]". Required variables are checked before probing so a missing token is named as the cause instead of surfacing as a failed handshake.
func mcpAddPresetCLI(args []string) int {
	var name, as string
	for i := 0; i < len(args); i++ {
		flag, value, inline := strings.Cut(args[i], "=")
		if flag != "--preset" && flag != "--as" {
			fmt.Fprintf(os.Stderr, "mcp add --preset: unexpected argument %q\n", args[i])
			return 2
		}
		if !inline {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "mcp add: %s needs a value\n", flag)
				return 2
			}
			i++
			value = args[i]
		}
		if flag == "--preset" {
			name = value
		} else {
			as = value
		}
	}
	p, err := mcpsetup.LookupPreset(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp add: %v\n", err)
		return 2
	}
	if as != "" {
		p.Entry.Name = as
	}
	if missing := p.MissingEnv(os.LookupEnv); len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "mcp add --preset %s: set %s in the environment first; the config stores only references to them\n", p.Name, strings.Join(missing, " and "))
		return 1
	}
	fmt.Printf("preset %s: %s\n", p.Name, p.Summary)
	return mcpAddEntry(p.Entry)
}
