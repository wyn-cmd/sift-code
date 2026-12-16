package boot

import (
	"reasonix/internal/contract/tool"
	"reasonix/internal/runtime/delegation"
)

// addDelegationTools registers the sub-agent tools. When the composition names its own tools its
// sub-agents use them, & the tool says so; any other session keeps the three-tool wording & its bytes.
func addDelegationTools(reg *tool.Registry, runner *delegation.Runner, store *delegation.SubagentStore, root string, sessionTools bool) {
	spawner := delegation.NewSpawner(runner)
	if sessionTools {
		spawner.WithSessionTools()
	}
	reg.Add(spawner)
	reg.Add(delegation.NewSubagentResultTool(store, root))
}
