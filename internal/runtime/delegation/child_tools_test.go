package delegation

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/runtime/agent"
)

func TestChildToolsDefaultToTheThreeAPlainSessionLends(t *testing.T) {
	if got := childDefaultTools(context.Background()); !slices.Equal(got, []string{"read_file", "write_file", "bash"}) {
		t.Fatalf("default child tools = %v", got)
	}
}

// The child hide-list is in the agent package, which cannot import this one, so it spells the
// spawn tool's name out; this keeps the two from drifting & a child from starting children.
func TestSubagentsAreNeverOfferedTheSpawnTool(t *testing.T) {
	if !slices.Contains(agent.SubagentMetaTools(), SpawnToolName) {
		t.Fatalf("%q is not hidden from sub-agents", SpawnToolName)
	}
}

func TestNarrowTools(t *testing.T) {
	defaults := []string{"read_file", "nmap_scan", "net_calc"}
	for name, tc := range map[string]struct {
		allowed []string
		want    []string
		fails   bool
	}{
		"none asked keeps every default":         {nil, defaults, false},
		"a subset keeps default order":           {[]string{"net_calc", "read_file"}, []string{"read_file", "net_calc"}, false},
		"a tool outside the defaults is ignored": {[]string{"net_calc", "edit_file"}, []string{"net_calc"}, false},
		"nothing left is refused, not widened":   {[]string{"edit_file"}, nil, true},
	} {
		got, err := narrowTools(defaults, tc.allowed)
		if (err != nil) != tc.fails || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
}

// A plain session's tool text, which is part of the cached prefix, is not touched by the
// composition wording; only a composition that names its tools changes it.
func TestSpawnerWordingChangesOnlyForACompositionThatNamesItsTools(t *testing.T) {
	plain, wide := NewSpawner(nil), NewSpawner(nil).WithSessionTools()
	if !strings.Contains(plain.Description(), spawnPlainTools) || !strings.Contains(string(plain.Schema()), spawnPlainNarrow) {
		t.Fatal("the plain wording changed")
	}
	if strings.Contains(wide.Description(), spawnPlainTools) || !strings.Contains(wide.Description(), spawnSessionTools) {
		t.Fatalf("the composition wording is wrong: %s", wide.Description())
	}
	if strings.Contains(string(wide.Schema()), spawnPlainNarrow) || !strings.Contains(string(wide.Schema()), spawnSessionNarr) {
		t.Fatalf("the composition schema is wrong: %s", wide.Schema())
	}
	for name, s := range map[string]*Spawner{"plain": plain, "wide": wide} {
		if !json.Valid(s.Schema()) {
			t.Errorf("%s schema is not valid JSON", name)
		}
	}
}
