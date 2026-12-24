package agentcomposition

import (
	_ "embed"
	"encoding/json"
)

//go:embed builtins.json
var builtinData []byte

const (
	BuiltinGeneral    = "builtin:general"
	BuiltinMinimal    = "builtin:minimal"
	BuiltinSecTriage  = "builtin:sec-triage"
	BuiltinNetDiag    = "builtin:net-diag"
	BuiltinSecActive  = "builtin:sec-active"
	BuiltinWebPentest = "builtin:web-pentest"
	BuiltinNetChange  = "builtin:net-change"
	BuiltinOperator   = "builtin:operator"
	BuiltinBlackBox   = "builtin:black-box"
	BuiltinOSINT      = "builtin:osint"
)

func Builtins() []Definition {
	var out []Definition
	_ = json.Unmarshal(builtinData, &out)
	return out
}

// IsSiftBuiltin reports whether id registers the sift tools & redacts egress by
// default. Operator does, but it keeps file-mutation tools, so it is not hardened.
func IsSiftBuiltin(id string) bool {
	return IsHardenedBuiltin(id) || id == BuiltinOperator || id == BuiltinBlackBox || id == BuiltinOSINT
}

// IsHardenedBuiltin reports whether id is a built-in composition that defaults
// to hardened artifact handling (no file-mutation tools + automatic LLM egress
// redaction).
func IsHardenedBuiltin(id string) bool {
	switch id {
	case BuiltinSecTriage, BuiltinNetDiag, BuiltinSecActive, BuiltinNetChange, BuiltinWebPentest:
		return true
	}
	return false
}
