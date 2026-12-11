package sift

import (
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
)

// Register adds all sift-code Phase 2 triage tools to reg, confined to workspaceRoot.
func Register(reg *tool.Registry, workspaceRoot string) {
	if reg == nil {
		return
	}
	root := filepath.Clean(workspaceRoot)
	reg.Add(newSecretScanTool(root))
	reg.Add(newLogTriageTool(root))
	reg.Add(newConfigAuditTool(root))
	reg.Add(newCLIBridgeTool(root))
	reg.Add(newNetCalcTool())
	reg.Add(newNetConfigLintTool(root))
	reg.Add(newPcapInspectTool(root))
}

// resolveConfinedPath resolves rel (or abs) inside workspaceRoot and rejects traversal outside it.
func resolveConfinedPath(root, target string) (string, bool) {
	if strings.TrimSpace(target) == "" {
		return root, true
	}
	var abs string
	if filepath.IsAbs(target) {
		abs = filepath.Clean(target)
	} else {
		abs = filepath.Clean(filepath.Join(root, target))
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return abs, true
}
