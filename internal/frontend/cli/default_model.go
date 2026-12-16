package cli

import (
	"fmt"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
	"reasonix/internal/ext/extension/providerext"
)

// resolveModelForCLI picks the chat model a CLI subcommand should boot on. A
// keyless default falls through to the first configured chat provider, while
// explicit model choices remain strict.
//
// Semantics:
//
//   - explicitRef == "": Config.ResolveNewSessionChatModel supplies the shared
//     default/fallback policy used by boot and desktop. Non-chat models are
//     never selected as a fallback.
//
//   - explicitRef != "": the caller asked for this exact ref (--model flag,
//     ACP session param, etc.). The ref must resolve AND be configured.
//     There is no silent fallback — explicit choices that misfire must
//     fail loudly so the user is not quietly rerouted onto a model they
//     did not ask for. Plugin-namespaced refs (plugin/<plugin>/<provider>/
//     <model>) pass through unresolved: they belong to extension sidecars,
//     not the config catalog, and boot's merged resolver is their only gate.
func resolveModelForCLI(explicitRef string, cfg *config.Config) (ref string, fallback bool, err error) {
	explicitRef = strings.TrimSpace(explicitRef)
	if explicitRef != "" {
		if providerext.PluginRefOwner(explicitRef) != "" {
			return explicitRef, false, nil
		}
		entry, ok := cfg.ResolveModel(explicitRef)
		if !ok {
			return "", false, fmt.Errorf("unknown model %q", explicitRef)
		}
		if !entry.Configured() {
			// Provider keys resolve only from the Reasonix credentials file, so
			// naming the variable alone sends users to their shell environment.
			return "", false, fmt.Errorf("model %q %w: add %s=<key> to %s or run `sift-code setup` (shell environment variables are not read)", explicitRef, provider.ErrKeyMissing, entry.APIKeyEnv, cfg.Roots().UserCredentialsPath())
		}
		return entry.Name + "/" + entry.Model, false, nil
	}
	start, _ := cfg.ResolveNewSessionChatModel()
	return start.Ref, start.Fallback, nil
}
