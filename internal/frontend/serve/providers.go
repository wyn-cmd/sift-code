// providers.go — adding, listing and removing model providers.
package serve

// hostGrants are the surfaces a host opens on behalf of its one local client.
// They travel together because they are one decision — "this server is a window,
// not a network service" — and three independent bools spell states no host
// means: signing in but not switching folders, editing providers but not either.
type hostGrants struct {
	workspaceSwitch bool // POST /workspace; see AllowWorkspaceSwitch
	providerEdit    bool // /providers writes; see AllowProviderEdit
	localDesktop    bool // POST /workspace/editor, GET /workspace/locate; see AllowLocalDesktop
}

// AllowProviderEdit grants the /providers routes. Off until a host asks:
// adding one writes an API key into the credential store of the machine
// running the kernel, so a server reachable over the network must not let a
// client do it. The desktop shell asks because its only client is its window.
func (s *Server) AllowProviderEdit() { s.grants.providerEdit = true }
