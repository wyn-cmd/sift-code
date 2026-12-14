package sift

import (
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

// Endpoints is what each live-system tool may reach: suzieq_query only the
// configured server, batfish_query only its loopback container, nuclei_scan only
// targets in scope or approved, the Nornir tools only devices in scope, and the
// intel readers only the local feed cache.
type Endpoints struct {
	SuzieQ     SuzieQEndpoint
	Batfish    BatfishEndpoint
	Nuclei     NucleiEndpoint
	Nornir     NornirEndpoint
	Intel      IntelEndpoint
	Trivy      TrivyEndpoint
	Volatility VolatilityEndpoint
}

// Register adds the sift-code triage tools to reg, confined to workspaceRoot.
// External scanners launch under sb, the same OS sandbox spec as bash.
func Register(reg *tool.Registry, workspaceRoot string, sb sandbox.Spec, ep Endpoints) {
	if reg == nil {
		return
	}
	root := filepath.Clean(workspaceRoot)
	reg.Add(newSecretScanTool(root))
	reg.Add(newLogTriageTool(root))
	reg.Add(newConfigAuditTool(root))
	scanners := scannerHost{root: root, sb: sb}
	reg.Add(newCLIBridgeTool(scanners))
	reg.Add(newNetCalcTool())
	reg.Add(newNetConfigLintTool(root))
	reg.Add(newPcapInspectTool(root))
	reg.Add(newSemgrepScanTool(scanners))
	reg.Add(newTrivyScanTool(scanners, ep.Intel, ep.Trivy))
	reg.Add(newYaraScanTool(scanners))
	reg.Add(newTsharkInspectTool(scanners))
	reg.Add(newOsqueryQueryTool(scanners))
	reg.Add(newGitleaksScanTool(scanners))
	reg.Add(newKubeBenchTool(scanners))
	reg.Add(newSigmaCheckTool(root))
	reg.Add(newIOCExtractTool(root, ep.Intel))
	reg.Add(newBinaryTriageTool(root))
	reg.Add(newCryptoDecodeTool(root))
	reg.Add(newFileCarveTool(root))
	reg.Add(newSuzieQQueryTool(ep.SuzieQ))
	reg.Add(newBatfishQueryTool(root, ep.Batfish))
	reg.Add(newNucleiScanTool(scanners, ep.Nuclei))
	nornir := nornirHost{h: scanners, ep: ep.Nornir}
	reg.Add(newNornirGetTool(nornir))
	reg.Add(newNornirChangeTool(nornir))
	reg.Add(newVolatilityInspectTool(root, ep.Volatility))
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
