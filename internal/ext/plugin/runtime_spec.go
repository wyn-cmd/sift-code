package plugin

import (
	"reflect"

	"reasonix/internal/safety/sandbox"
)

// MCPRuntimeSpecMatches compares the complete host-local runtime behavior of
// two specs while deliberately excluding non-behavioral handles such as the
// stderr writer and LaunchManager pointer. Secret values are compared only in
// memory and are never serialized into diagnostics or provider-visible state.
func MCPRuntimeSpecMatches(a, b Spec) bool {
	return reflect.DeepEqual(mcpRuntimeSpecIdentityOf(a), mcpRuntimeSpecIdentityOf(b))
}

func canonicalMCPRuntimeSandbox(in sandbox.Spec) sandbox.Spec {
	// Pins and Windows grant state are launch-time snapshots, not configuration:
	// a state directory touched between boot and connect must not read as drift.
	in.Pins = nil
	in.GrantSID = ""
	in.GrantFault = nil
	in.WriteRoots = nonEmptyStrings(in.WriteRoots)
	in.ReadRoots = nonEmptyStrings(in.ReadRoots)
	in.AppContainerWriteRoots = nonEmptyStrings(in.AppContainerWriteRoots)
	in.ForbidReadRoots = nonEmptyStrings(in.ForbidReadRoots)
	return in
}
