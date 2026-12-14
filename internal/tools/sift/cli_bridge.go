package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

// KnownExternalTools lists the allowlisted wyn-cmd security & network triage
// CLIs that sift_tool can discover on PATH and execute directly without a shell.
var KnownExternalTools = []string{
	"agent-skill-audit",
	"authlog-sessions",
	"cron-lint",
	"dirguard",
	"entropy-scan",
	"env-audit",
	"evtx-triage",
	"har-sanitize",
	"incident-timeline",
	"logsentinel",
	"mcp-config-audit",
	"net-pulse",
	"pcap-triage",
	"port-sentinel",
	"workflow-pin-audit",
}

// ExternalToolStatus describes whether a known external triage CLI is available on PATH.
type ExternalToolStatus struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
}

// DetectInstalledTools probes PATH for all KnownExternalTools.
func DetectInstalledTools() []ExternalToolStatus {
	out := make([]ExternalToolStatus, 0, len(KnownExternalTools))
	for _, name := range KnownExternalTools {
		p, err := exec.LookPath(name)
		out = append(out, ExternalToolStatus{
			Name:      name,
			Installed: err == nil && p != "",
			Path:      p,
		})
	}
	return out
}

// cliBridgeTool runs an allowlisted CLI under the same OS sandbox spec as bash:
// its argv is free-form, so confinement rather than argument checks bounds it.
type cliBridgeTool struct{ h scannerHost }

func newCLIBridgeTool(h scannerHost) *cliBridgeTool { return &cliBridgeTool{h: h} }

func (t *cliBridgeTool) Name() string { return "sift_tool" }
func (t *cliBridgeTool) Description() string {
	return "Discover and invoke installed wyn-cmd security & networking CLI tools (pcap-triage, evtx-triage, logsentinel, port-sentinel, net-pulse, entropy-scan, env-audit, mcp-config-audit, etc.) directly without shell interpolation, inside the OS sandbox (writes confined to the workspace). Use action=\"list\" first to see which tools are installed."
}
func (t *cliBridgeTool) ReadOnly() bool { return false }
func (t *cliBridgeTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["list", "run"], "description": "list available tools or run an allowlisted tool." },
    "tool": { "type": "string", "description": "Allowlisted tool name when action is run." },
    "args": { "type": "array", "items": { "type": "string" }, "description": "Command-line arguments passed directly to the binary (no shell)." },
    "timeout_sec": { "type": "integer", "description": "Execution timeout in seconds (default: 30, max: 120)." }
  }
}`)
}

func (t *cliBridgeTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var req struct {
		Action     string   `json:"action"`
		Tool       string   `json:"tool"`
		Args       []string `json:"args"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return "", fmt.Errorf("sift_tool: invalid args: %w", err)
	}

	switch req.Action {
	case "list":
		statuses := DetectInstalledTools()
		var b strings.Builder
		installed := 0
		for _, s := range statuses {
			if s.Installed {
				installed++
			}
		}
		fmt.Fprintf(&b, "sift_tool: %d/%d wyn-cmd triage CLIs installed on PATH\n", installed, len(statuses))
		for _, s := range statuses {
			if s.Installed {
				fmt.Fprintf(&b, "- [installed] %s (%s)\n", s.Name, s.Path)
			} else {
				fmt.Fprintf(&b, "- [missing]   %s\n", s.Name)
			}
		}
		return b.String(), nil

	case "run":
		name := strings.TrimSpace(req.Tool)
		if !slices.Contains(KnownExternalTools, name) {
			return "", fmt.Errorf("sift_tool: %q is not in the allowlisted wyn-cmd tool list", name)
		}
		res, err := t.h.run(ctx, name, req.Args, nil, clampTimeout(req.TimeoutSec, 30, 120))
		if err != nil {
			return "", fmt.Errorf("sift_tool: %w", err)
		}
		return capRender(renderCLIBridge(name, res)), nil

	default:
		return "", fmt.Errorf("sift_tool: unknown action %q (want list or run)", req.Action)
	}
}

// renderCLIBridge keeps a non-zero exit as output: triage CLIs exit non-zero to
// report findings, so the code is information for the model, not a tool failure.
func renderCLIBridge(name string, res scannerResult) string {
	var b strings.Builder
	if res.exitCode != 0 {
		fmt.Fprintf(&b, "sift_tool(%s) exited %d:\n", name, res.exitCode)
	}
	b.Write(res.stdout)
	if res.truncated {
		b.WriteString("\n...[stdout exceeded 16MB; the rest was not read]...\n")
	}
	if res.stderr != "" {
		fmt.Fprintf(&b, "\n[stderr]\n%s\n", stderrTail(res.stderr))
	}
	return b.String()
}
