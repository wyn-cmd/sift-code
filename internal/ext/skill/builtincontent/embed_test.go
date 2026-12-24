package builtincontent_test

import (
	"strings"
	"testing"

	"reasonix/internal/ext/skill/builtincontent"
)

func TestLoadReasonixGuide(t *testing.T) {
	sk, err := builtincontent.LoadReasonixGuide()
	if err != nil {
		t.Fatal(err)
	}
	if sk.Name != "reasonix-guide" {
		t.Fatalf("name = %q", sk.Name)
	}
	if sk.Description == "" {
		t.Fatal("missing description")
	}
	if sk.RunAs != "inline" {
		t.Fatalf("runAs = %q, want inline", sk.RunAs)
	}
	if !strings.Contains(sk.Body, "reasonix doctor capabilities") {
		t.Fatal("body should recommend doctor capabilities")
	}
	if strings.Contains(strings.ToLower(sk.Frontmatter["auto-use"]), "require") {
		t.Fatal("guide must not set auto-use require")
	}
}

func TestParseSkillMarkdownStable(t *testing.T) {
	raw := "---\nname: demo\ndescription: d\nrunAs: inline\n---\n\n# hi\n"
	a, err := builtincontent.ParseSkillMarkdown("demo/SKILL.md", raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := builtincontent.ParseSkillMarkdown("demo/SKILL.md", raw)
	if err != nil {
		t.Fatal(err)
	}
	if a.Body != b.Body || a.Description != b.Description {
		t.Fatal("parse not deterministic")
	}
}

func TestAutomatedPentestPlaybookLoads(t *testing.T) {
	sk, err := builtincontent.LoadAutomatedPentestPlaybook()
	if err != nil {
		t.Fatal(err)
	}
	if sk.Name != "automated-pentest" || sk.Description == "" {
		t.Fatalf("playbook header = %+v", sk)
	}
	for _, want := range []string{
		"## Operating boundaries",
		"## Adversarial gate before reporting a finding",
		"## Finding proof standard",
		"## Negative observations and blind spots",
		"## Wrap-up priority",
	} {
		if !strings.Contains(sk.Body, want) {
			t.Errorf("playbook body missing %q", want)
		}
	}
}

func TestOSINTAndCTFSkillsLoad(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wantText string
	}{
		{"osint-recon", "## 6-Stage Recon Pipeline"},
		{"geo-osint", "## 3. Candidate Board"},
		{"ctf-osint", "## 2. Pivot by Challenge Track"},
		{"ctf-pwn", "### 4. Build & Verify the `pwntools` Script"},
		{"priv-esc", "### 2. Linux Escalation Checklist"},
		{"ctf", "/ctf-osint"},
	} {
		sk, err := builtincontent.LoadBuiltinSkill(tc.name)
		if err != nil {
			t.Fatalf("LoadBuiltinSkill(%q): %v", tc.name, err)
		}
		if sk.Name != tc.name {
			t.Errorf("%s: name = %q", tc.name, sk.Name)
		}
		if sk.Description == "" {
			t.Errorf("%s: missing description", tc.name)
		}
		if sk.RunAs != "subagent" {
			t.Errorf("%s: runAs = %q, want subagent", tc.name, sk.RunAs)
		}
		if sk.Frontmatter["invocation"] != "manual" {
			t.Errorf("%s: invocation = %q, want manual", tc.name, sk.Frontmatter["invocation"])
		}
		if tc.name != "ctf" && tc.name != "ctf-pwn" && sk.Frontmatter["allowed-tools"] == "" && sk.Frontmatter["read-only"] != "true" {
			t.Errorf("%s: read-only = %q, want true", tc.name, sk.Frontmatter["read-only"])
		}
		if !strings.Contains(sk.Body, tc.wantText) {
			t.Errorf("%s: body missing %q", tc.name, tc.wantText)
		}
	}
}
