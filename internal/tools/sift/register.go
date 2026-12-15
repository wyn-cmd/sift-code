package sift

import (
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

// Endpoints is what each live-system tool may reach: suzieq_query only the
// configured server, batfish_query only its loopback container, nuclei_scan and nmap_scan only
// targets in scope or approved, the Nornir tools only devices in scope, and the
// intel readers only the local feed cache.
type Endpoints struct {
	SuzieQ     SuzieQEndpoint
	Batfish    BatfishEndpoint
	Nuclei     NucleiEndpoint
	Engagement EngagementEndpoint
	Nmap       NmapEndpoint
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
	add := func(t tool.Tool) { reg.Add(ledgered{Tool: t, root: root, eng: ep.Engagement}) }
	add(newSecretScanTool(root))
	add(newLogTriageTool(root))
	add(newConfigAuditTool(root))
	scanners := scannerHost{root: root, sb: sb, eng: ep.Engagement}
	add(newCLIBridgeTool(scanners))
	add(newNetCalcTool())
	add(newNetConfigLintTool(root))
	add(newPcapInspectTool(root))
	add(newSemgrepScanTool(scanners))
	add(newTrivyScanTool(scanners, ep.Intel, ep.Trivy))
	add(newYaraScanTool(scanners))
	add(newTsharkInspectTool(scanners))
	add(newOsqueryQueryTool(scanners))
	add(newGitleaksScanTool(scanners))
	add(newKubeBenchTool(scanners))
	add(newSigmaCheckTool(root))
	add(newIOCExtractTool(root, ep.Intel))
	add(newBinaryTriageTool(root))
	add(newCryptoDecodeTool(root))
	add(newFileCarveTool(root))
	add(newCertInspectTool(root))
	add(newReportExportTool(root))
	add(newPentestReportTool(root, ep.Engagement))
	add(newSuzieQQueryTool(ep.SuzieQ))
	add(newBatfishQueryTool(root, ep.Batfish))
	add(newNucleiScanTool(scanners, ep.Nuclei))
	add(newNmapScanTool(scanners, ep.Nmap))
	nornir := nornirHost{h: scanners, ep: ep.Nornir}
	add(newNornirGetTool(nornir))
	add(newNornirChangeTool(nornir))
	add(newVolatilityInspectTool(root, ep.Volatility))
	reg.Add(newEngagementLogTool(root))
	reg.Add(newEngagementRequestTool(root, ep.Engagement))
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
