package control

import (
	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/ext/command"
)

func compositionCommands(commands []command.Command, binding *agentcomposition.Binding) []command.Command {
	out := []command.Command{}
	var d agentcomposition.Definition
	allowPackages := true
	if binding != nil {
		d = binding.Resolved
		if agentcomposition.IsSiftBuiltin(binding.Version.Definition.ID) && d.Extensions.Mode == agentcomposition.Inherit {
			allowPackages = false
		}
	}
	for _, cmd := range commands {
		if !d.Commands.Allows(cmd.Name) {
			continue
		}
		if cmd.Plugin != "" && (!allowPackages || !d.Extensions.Allows(cmd.Plugin)) {
			continue
		}
		out = append(out, cmd)
	}
	return out
}

// compositionAllowsPlugin reports whether a package-contributed resource may
// enter a live composition. Built-in sift compositions are closed to inherited
// packages, so a package loads there only when the user's composition selects it.
func compositionAllowsPlugin(binding *agentcomposition.Binding, plugin string) bool {
	if binding == nil {
		return true
	}
	if !binding.Resolved.Extensions.Allows(plugin) {
		return false
	}
	if agentcomposition.IsSiftBuiltin(binding.Version.Definition.ID) && binding.Resolved.Extensions.Mode == agentcomposition.Inherit {
		return false
	}
	return true
}
