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
	BuiltinSecActive = "builtin:sec-active"
	BuiltinNetChange = "builtin:net-change"
)

func Builtins() []Definition {
	var out []Definition
	_ = json.Unmarshal(builtinData, &out)
	return out
}

// IsHardenedBuiltin reports whether id is a built-in composition that defaults
// to hardened artifact handling (no file-mutation tools + automatic LLM egress
// redaction).
func IsHardenedBuiltin(id string) bool {
	switch id {
	case BuiltinSecTriage, BuiltinNetDiag, BuiltinSecActive, BuiltinNetChange:
		return true
	}
	return false
}
