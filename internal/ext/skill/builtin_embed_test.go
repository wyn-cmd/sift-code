package skill

import (
	"slices"
	"testing"
)

func TestEmbeddedSkillsPreserveReadOnlyAndMetadata(t *testing.T) {
	skills := loadEmbeddedBuiltins()
	byName := make(map[string]Skill, len(skills))
	for _, sk := range skills {
		byName[sk.Name] = sk
	}

	for _, name := range []string{"geo-osint", "ctf-rev", "ctf-crypto", "ctf-forensics", "priv-esc"} {
		sk, ok := byName[name]
		if !ok {
			t.Fatalf("embedded skill %q not found", name)
		}
		if !sk.ReadOnly {
			t.Errorf("embedded skill %q: ReadOnly = false, want true", name)
		}
		if sk.RunAs != RunSubagent {
			t.Errorf("embedded skill %q: RunAs = %q, want %q", name, sk.RunAs, RunSubagent)
		}
		if sk.Invocation != "manual" {
			t.Errorf("embedded skill %q: Invocation = %q, want manual", name, sk.Invocation)
		}
	}
}

// The OSINT playbooks need lookups the read-only registry strips, so an explicit
// tool list bounds them instead: no shell, no file edits, no active scanners.
func TestOSINTSkillsAreBoundedByTheirToolList(t *testing.T) {
	seen := 0
	for _, sk := range loadEmbeddedBuiltins() {
		if sk.Name != "osint-recon" && sk.Name != "ctf-osint" {
			continue
		}
		seen++
		if sk.ReadOnly || sk.RunAs != RunSubagent || sk.Invocation != "manual" {
			t.Errorf("%s: ReadOnly=%v RunAs=%q Invocation=%q", sk.Name, sk.ReadOnly, sk.RunAs, sk.Invocation)
		}
		for _, want := range []string{"osint_lookup", "subfinder_scan", "osint_board"} {
			if !slices.Contains(sk.AllowedTools, want) {
				t.Errorf("%s lacks %s", sk.Name, want)
			}
		}
		for _, never := range []string{"bash", "write_file", "edit_file", "multi_edit", "use_capability", "nmap_scan", "nuclei_scan", "ffuf_fuzz"} {
			if slices.Contains(sk.AllowedTools, never) {
				t.Errorf("%s allows %s", sk.Name, never)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("found %d of the 2 OSINT skills", seen)
	}
}
