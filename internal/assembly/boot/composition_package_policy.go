package boot

import "reasonix/internal/contract/agentcomposition"

// packageResourcesAllowed reports whether installed plugin packages may enter a
// composition through inheritance. Built-in sift compositions are closed to
// inherited packages, so a package loads there only when the user's own
// composition explicitly selects it.
func packageResourcesAllowed(binding *agentcomposition.Binding) bool {
	if binding == nil {
		return true
	}
	if !agentcomposition.IsSiftBuiltin(binding.Version.Definition.ID) {
		return true
	}
	return binding.Resolved.Extensions.Mode != agentcomposition.Inherit
}

func compositionAllowsPlugin(binding *agentcomposition.Binding, plugin string) bool {
	if binding == nil {
		return true
	}
	if !packageResourcesAllowed(binding) {
		return false
	}
	return binding.Resolved.Extensions.Allows(plugin)
}
