package agentcomposition

import (
	_ "embed"
	"encoding/json"
)

//go:embed builtins.json
var builtinData []byte

const (
	BuiltinGeneral   = "builtin:general"
	BuiltinMinimal   = "builtin:minimal"
	BuiltinSecTriage = "builtin:sec-triage"
	BuiltinNetDiag   = "builtin:net-diag"
)

func Builtins() []Definition {
	var out []Definition
	_ = json.Unmarshal(builtinData, &out)
	return out
}

// IsHardenedBuiltin reports whether id is a built-in composition that defaults
// to hardened artifact handling (read-only file posture + automatic LLM egress
// redaction).
func IsHardenedBuiltin(id string) bool {
	return id == BuiltinSecTriage || id == BuiltinNetDiag
}
