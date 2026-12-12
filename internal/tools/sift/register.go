package sift

import (
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

// Register adds the sift-code triage tools to reg, confined to workspaceRoot. External scanners launch under sb (the same OS sandbox spec as bash), suzieq_query talks only to the user-configured endpoint sq, batfish_query talks only to the loopback container bf describes, nuclei_scan reaches only targets nu's scope or a person allows, and the
// Nornir tools reach only devices inside no's scope.
func Register(reg *tool.Registry, workspaceRoot string, sb sandbox.Spec, sq SuzieQEndpoint, bf BatfishEndpoint, nu NucleiEndpoint, no NornirEndpoint) {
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
	reg.Add(newNucleiScanTool(scanners, nu))
	nornir := nornirHost{h: scanners, ep: no}
	reg.Add(newNornirGetTool(nornir))
	reg.Add(newNornirChangeTool(nornir))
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
