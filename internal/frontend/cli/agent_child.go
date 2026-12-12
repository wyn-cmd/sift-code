package cli

import (
	"os"

	"reasonix/internal/base/secrets"
)

// inAgentChild reports whether the host started this process for an agent tool.
// The marker is inherited by every subprocess the host launches for the agent; a
// child can clear its own environment, so this guards against an agent that does
// not try to hide, and it is not the sandbox's boundary.
func inAgentChild() bool { return os.Getenv(secrets.AgentChildEnv) == "1" }
