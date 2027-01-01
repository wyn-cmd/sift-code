package shellrun

import (
	"regexp"
	"strings"
)

// ansiEscapeRe matches terminal CSI sequences (colors, cursor motion, line/screen
// clears) and OSC sequences (hyperlinks, titles) terminated by BEL or ST.
var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)

// cleanShellOutput removes invisible terminal escape sequences and collapses
// bare carriage-return progress updates while preserving CRLF line endings.
// Strings with neither escape codes nor bare CRs are returned without allocating.
func cleanShellOutput(s string) string {
	if s == "" {
		return s
	}
	if strings.IndexByte(s, '\x1b') >= 0 {
		s = ansiEscapeRe.ReplaceAllString(s, "")
	}
	if !hasBareCR(s) {
		return s
	}
	return collapseBareCR(s)
}

func hasBareCR(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' && (i+1 >= len(s) || s[i+1] != '\n') {
			return true
		}
	}
	return false
}

// collapseBareCR resolves lines containing bare '\r' (progress bars, spinners)
// to their final non-empty overwritten segment while keeping '\r\n' endings intact.
func collapseBareCR(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, ending string
		if nl < 0 {
			line = s
			s = ""
		} else if nl > 0 && s[nl-1] == '\r' {
			line = s[:nl-1]
			ending = "\r\n"
			s = s[nl+1:]
		} else {
			line = s[:nl]
			ending = "\n"
			s = s[nl+1:]
		}
		if strings.IndexByte(line, '\r') >= 0 {
			line = lastNonEmptySegment(line)
		}
		b.WriteString(line)
		b.WriteString(ending)
	}
	return b.String()
}

func lastNonEmptySegment(line string) string {
	parts := strings.Split(line, "\r")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" {
			return parts[i]
		}
	}
	return ""
}
