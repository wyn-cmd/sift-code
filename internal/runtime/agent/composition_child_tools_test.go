package agent

import (
	"context"
	"slices"
	"testing"

	"reasonix/internal/contract/agentcomposition"
)

func boundTo(mode string, ids ...string) context.Context {
	b := &agentcomposition.Binding{}
	b.Version.Definition.Tools.Mode = mode
	for _, id := range ids {
		b.Resolved.Tools.Members = append(b.Resolved.Tools.Members, agentcomposition.Module{ID: id})
	}
	return context.WithValue(context.Background(), compositionContextKey{}, b)
}

func TestCompositionChildToolsFollowACompositionThatNamesItsTools(t *testing.T) {
	if got := CompositionChildTools(boundTo(agentcomposition.Select, "read_file", "nmap_scan")); !slices.Equal(got, []string{"read_file", "nmap_scan"}) {
		t.Fatalf("a selecting composition gave %v", got)
	}
}

func TestCompositionChildToolsAreNilWhenTheSessionsToolsAreInherited(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"inheriting":  boundTo(agentcomposition.Inherit, "read_file", "bash", "edit_file"),
		"no binding":  context.Background(),
		"empty value": context.WithValue(context.Background(), compositionContextKey{}, (*agentcomposition.Binding)(nil)),
	} {
		if got := CompositionChildTools(ctx); got != nil {
			t.Errorf("%s: gave %v, want nil", name, got)
		}
	}
}
