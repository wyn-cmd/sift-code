package sift

import (
	"encoding/json"
	"strings"

	"reasonix/internal/contract/tool"
)

// targetFacingTools are the sift tools whose output carries content from a
// live target or target-side service, not the local workspace.
var targetFacingTools = map[string]bool{
	"nuclei_scan": true, "nmap_scan": true, "sqli_check": true, "ffuf_fuzz": true, "web_crawl": true, "mitm_proxy": true,
	"net_probe": true, "prowler_scan": true, "nornir_get": true, "nornir_change": true,
	"suzieq_query": true, "batfish_query": true, "sift_tool": true, "interactive_session": true,
	"blackbox_web": true, "browser_scan": true, "oob_probe": true,
}

// IsTargetFacingTool reports whether a sift tool talks to a live target.
func IsTargetFacingTool(name string) bool { return targetFacingTools[strings.TrimSpace(name)] }

// ToolProvenance returns the host's provenance for a sift tool call.
func ToolProvenance(toolName string, args json.RawMessage) tool.Provenance {
	if !IsTargetFacingTool(toolName) {
		return tool.Provenance{Kind: tool.ProvenanceWorkspace}
	}
	return tool.Provenance{Kind: tool.ProvenanceTarget, Source: provenanceTargetSource(args)}
}

// ToolProvenanceLabel renders the provenance label stored on ledger entries.
func ToolProvenanceLabel(toolName string, args json.RawMessage) string {
	return tool.ProvenanceLabel(ToolProvenance(toolName, args))
}

func provenanceTargetSource(args json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(args, &m) != nil {
		return ""
	}
	for _, k := range []string{"target", "url", "host", "account_id", "device", "program"} {
		s, ok := m[k].(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		s = strings.TrimSpace(s)
		if k == "url" || strings.Contains(s, "://") {
			if host := tool.HostOf(s); host != "" {
				return host
			}
		}
		return oneLine(s, 64)
	}
	return ""
}
