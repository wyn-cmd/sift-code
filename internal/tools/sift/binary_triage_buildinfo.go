package sift

import (
	"bytes"
	"debug/buildinfo"
	"fmt"
	"strings"
)

const goBuildInfoMaxDeps = 80

// renderGoBuildInfo reports a Go executable's toolchain, module, build settings,
// VCS revision, & module dependency versions; non-Go files add nothing.
func renderGoBuildInfo(b *strings.Builder, data []byte) {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return
	}
	fmt.Fprintf(b, "\ngo build info:\n  toolchain: %s\n", bi.GoVersion)
	if bi.Main.Path != "" {
		version := bi.Main.Version
		if version == "" {
			version = "(devel)"
		}
		fmt.Fprintf(b, "  module: %s %s\n", bi.Main.Path, version)
	}
	var settings []string
	var revision, vcsTime string
	var modified bool
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS", "GOARCH", "CGO_ENABLED", "-buildmode", "-trimpath":
			settings = append(settings, s.Key+"="+s.Value)
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if len(settings) > 0 {
		fmt.Fprintf(b, "  build settings: %s\n", strings.Join(settings, " "))
	}
	if revision != "" {
		short := revision
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(b, "  vcs: commit %s", short)
		if vcsTime != "" {
			fmt.Fprintf(b, " at %s", vcsTime)
		}
		if modified {
			b.WriteString(" (modified working tree)")
		}
		b.WriteString("\n")
	}
	if len(bi.Deps) == 0 {
		return
	}
	fmt.Fprintf(b, "  module dependencies (%d):\n", len(bi.Deps))
	for i, dep := range bi.Deps {
		if i == goBuildInfoMaxDeps {
			fmt.Fprintf(b, "    ... %d more\n", len(bi.Deps)-goBuildInfoMaxDeps)
			break
		}
		line := dep.Path
		if dep.Version != "" {
			line += " " + dep.Version
		}
		if dep.Replace != nil {
			replacement := dep.Replace.Path
			if dep.Replace.Version != "" {
				replacement += " " + dep.Replace.Version
			}
			line += " => " + replacement
		}
		fmt.Fprintf(b, "    - %s\n", line)
	}
}
