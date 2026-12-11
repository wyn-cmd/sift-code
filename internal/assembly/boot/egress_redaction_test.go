package boot

import (
	"testing"

	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/contract/config"
)

func TestEgressRedactorAutoActivationPolicy(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	cases := []struct {
		name     string
		mode     string
		compID   string
		override *bool
		wantOn   bool
	}{
		{"auto_general_off", "auto", agentcomposition.BuiltinGeneral, nil, false},
		{"auto_empty_off", "", "", nil, false},
		{"auto_sec_triage_on", "auto", agentcomposition.BuiltinSecTriage, nil, true},
		{"auto_net_diag_on", "auto", agentcomposition.BuiltinNetDiag, nil, true},
		{"always_general_on", "always", agentcomposition.BuiltinGeneral, nil, true},
		{"off_sec_triage_off", "off", agentcomposition.BuiltinSecTriage, nil, false},
		{"override_true_beats_off", "off", agentcomposition.BuiltinGeneral, boolPtr(true), true},
		{"override_false_beats_always", "always", agentcomposition.BuiltinSecTriage, boolPtr(false), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &builder{
				cfg: &config.Config{
					Secrets: config.SecretsConfig{
						EgressRedaction: tc.mode,
					},
				},
				opts: Options{
					AgentComposition: tc.compID,
					RedactOverride:   tc.override,
				},
			}
			r := b.egressRedactor()
			if r == nil {
				t.Fatal("egressRedactor() returned nil")
			}
			if got := r.Enabled(); got != tc.wantOn {
				t.Fatalf("Enabled() = %v, want %v", got, tc.wantOn)
			}
		})
	}
}
