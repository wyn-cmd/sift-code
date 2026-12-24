package skill

import (
	"regexp"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/shellsafe"
)

// maxGitHubBody keeps the playbook near the price of one extra round trip.
const maxGitHubBody = 4600

func githubSkill(t *testing.T) (*Store, Skill) {
	t.Helper()
	store := New(Options{HomeDir: testenv.TempDir(t)})
	sk, ok := store.Read("github")
	if !ok || sk.Scope != ScopeBuiltin || sk.RunAs != RunInline || sk.Invocation == "manual" {
		t.Fatalf("github = %+v, found %v", sk, ok)
	}
	return store, sk
}

// Every read the playbook tells the model to send must run without an approval,
// or following it costs the person a card per command.
func TestGitHubSkillGathersWithReadOnlyCommands(t *testing.T) {
	_, sk := githubSkill(t)
	_, gather, _ := strings.Cut(sk.Body, "| Task | Reads |")
	table, _, ok := strings.Cut(gather, "\n\n")
	if !ok {
		t.Fatal("the reads table is missing")
	}
	commands := regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(table, -1)
	if len(commands) < 10 {
		t.Fatalf("found %d commands in the reads table", len(commands))
	}
	commands = append(commands, []string{"", "gh run view 1 --log-failed"}, []string{"", "git diff main...HEAD --stat"})
	for _, c := range commands {
		if _, _, ok := shellsafe.CommandIsReadOnly(c[1]); !ok {
			t.Errorf("%q would ask for approval", c[1])
		}
	}
}

// The default listing keeps its descriptions with the skill in it: one line too
// many would drop every description at once.
func TestGitHubSkillCostsOneListingLine(t *testing.T) {
	store, sk := githubSkill(t)
	index := IndexBlock(store.List())
	if strings.Count(index, "- github") != 1 || !strings.Contains(index, "- github — Open or update a PR") {
		t.Fatalf("listing:\n%s", index)
	}
	if n := len(sk.Body); n > maxGitHubBody {
		t.Fatalf("body is %d bytes, over %d", n, maxGitHubBody)
	}
}
