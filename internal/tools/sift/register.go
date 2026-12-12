package sift

import (
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

// Register adds the sift-code triage tools to reg, confined to workspaceRoot. External scanners launch under sb (the same OS sandbox spec as bash), suzieq_query talks only to the user-configured endpoint sq, and batfish_query talks only to the loopback container bf describes.
func Register(reg *tool.Registry, workspaceRoot string, sb sandbox.Spec, sq SuzieQEndpoint, bf BatfishEndpoint) {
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
	scanners := scannerHost{root: root, sb: sb}
	reg.Add(newSemgrepScanTool(scanners))
	reg.Add(newTrivyScanTool(scanners))
	reg.Add(newYaraScanTool(scanners))
	reg.Add(newTsharkInspectTool(scanners))
	reg.Add(newOsqueryQueryTool(scanners))
	reg.Add(newSuzieQQueryTool(sq))
	reg.Add(newBatfishQueryTool(root, bf))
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
