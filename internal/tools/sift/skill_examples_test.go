package sift

import (
	"regexp"
	"strings"
	"testing"

	"reasonix/internal/ext/skill/builtincontent"
)

// Every osquery example a built-in skill teaches must pass the tool's own gate.
func TestBuiltinSkillOsqueryExamplesAreAccepted(t *testing.T) {
	inline := regexp.MustCompile("`(SELECT [^`]+)`")
	seen := 0
	skills, err := builtincontent.All()
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range skills {
		name := sk.Name
		for _, m := range inline.FindAllStringSubmatch(sk.Body, -1) {
			if strings.Contains(m[1], "...") {
				continue
			}
			seen++
			if _, err := singleSelect(m[1]); err != nil {
				t.Errorf("%s: %q refused: %v", name, m[1], err)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no osquery examples found")
	}
}
