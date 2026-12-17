package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
)

func TestAutomatedTaxonomyLookupReturnsStableIDs(t *testing.T) {
	for _, tc := range []struct {
		framework, query, want string
	}{
		{"wstg", "sql", "WSTG-INPV-05"},
		{"attack", "T1190", "T1190"},
		{"cwe", "79", "CWE-79"},
	} {
		first := AutomatedTaxonomyLookup(tc.framework, tc.query, 8)
		if len(first) == 0 || first[0].ID != tc.want {
			t.Fatalf("%s/%s = %+v, want stable id %s", tc.framework, tc.query, first, tc.want)
		}
		second := AutomatedTaxonomyLookup(tc.framework, tc.query, 8)
		if len(second) != len(first) || second[0].ID != first[0].ID || second[0].Title != first[0].Title {
			t.Fatalf("%s/%s lookup is not stable: %+v vs %+v", tc.framework, tc.query, first, second)
		}
	}
}

func TestAutomatedTaxonomyToolIsContextualAndBoundsLookups(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	tl := newAutomatedTaxonomyTool()
	if tl.ProviderVisible(context.Background()) {
		t.Fatal("taxonomy_lookup is visible outside an automated run")
	}
	ctx := tool.WithAutomatedCall(context.Background(), structuredCall("run-taxonomy"))
	if !tl.ProviderVisible(ctx) {
		t.Fatal("taxonomy_lookup is hidden during an automated run")
	}
	out, err := tl.Execute(ctx, json.RawMessage(`{"framework":"cwe","query":"injection","limit":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "cwe CWE-89") || !strings.Contains(out, "cwe CWE-78") {
		t.Fatalf("taxonomy output = %q", out)
	}
	if strings.Count(out, "\n") > 2 {
		t.Fatalf("taxonomy output ignored limit: %q", out)
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"framework":"wstg"}`)); err == nil || !strings.Contains(err.Error(), "automated run") {
		t.Fatalf("execute outside automated run err = %v, want refusal", err)
	}
}
