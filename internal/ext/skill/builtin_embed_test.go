package skill

import "testing"

func TestEmbeddedSkillsPreserveReadOnlyAndMetadata(t *testing.T) {
	skills := loadEmbeddedBuiltins()
	byName := make(map[string]Skill, len(skills))
	for _, sk := range skills {
		byName[sk.Name] = sk
	}

	for _, name := range []string{"osint-recon", "geo-osint", "ctf-osint", "ctf-rev", "ctf-crypto", "ctf-forensics", "priv-esc"} {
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
