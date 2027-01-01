package sift

import (
	"fmt"
	"path/filepath"
	"strings"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

// Endpoints is what each live-system tool may reach: suzieq_query only the
// configured server, batfish_query only its loopback container, nuclei_scan, nmap_scan
// and sqli_check only targets in scope or approved, the Nornir tools only devices in scope,
// and the intel readers only the local feed cache.
type Endpoints struct {
	SuzieQ     SuzieQEndpoint
	Ghidra     GhidraEndpoint
	Zword      ZwordEndpoint
	Batfish    BatfishEndpoint
	Nuclei     NucleiEndpoint
	Engagement EngagementEndpoint
	Nmap       NmapEndpoint
	Sqli       SqliEndpoint
	Ffuf       FfufEndpoint
	WebCrawl   WebCrawlEndpoint
	NetProbe   NetProbeEndpoint
	Nornir     NornirEndpoint
	Intel      IntelEndpoint
	Trivy      TrivyEndpoint
	OSV        OSVEndpoint
	Volatility VolatilityEndpoint
	Disk       DiskEndpoint
	Cloud      CloudEndpoint
	Hayabusa   HayabusaEndpoint
	Garak      GarakEndpoint
	Osint      OsintEndpoint
	OOB        OOBEndpoint
	Browser    BrowserEndpoint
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
	scanners := scannerHost{root: root, sb: sb, eng: ep.Engagement, limits: &targetLimits{}}
	add(newCLIBridgeTool(scanners))
	add(newInteractiveSessionTool(scanners))
	add(newNetCalcTool())
	add(newNetConfigLintTool(root))
	add(newPcapInspectTool(root))
	add(newSemgrepScanTool(scanners))
	add(newTrivyScanTool(scanners, ep.Intel, ep.Trivy))
	add(newOSVScanTool(scanners, ep.Intel, ep.OSV))
	add(newCheckovScanTool(scanners))
	add(newYaraScanTool(scanners))
	add(newTsharkInspectTool(scanners))
	add(newOsqueryQueryTool(scanners))
	add(newGitleaksScanTool(scanners))
	add(newKubeBenchTool(scanners))
	add(newSigmaCheckTool(root))
	add(newEvtxHuntTool(scanners, ep.Hayabusa))
	add(newSuricataPcapTool(scanners))
	add(newZeekPcapTool(scanners))
	add(newIAMPolicyCheckTool(root))
	add(newIOCExtractTool(root, ep.Intel))
	add(newBinaryTriageTool(root))
	add(newGhidraInspectTool(scanners, ep.Ghidra))
	add(newZwordInspectTool(scanners, ep.Zword))
	add(newCryptoDecodeTool(root))
	add(newJWTInspectTool(root))
	add(newFileCarveTool(root))
	add(newCertInspectTool(root))
	add(newReportExportTool(root))
	add(newPentestReportTool(root, ep.Engagement))
	add(newSuzieQQueryTool(ep.SuzieQ))
	add(newBatfishQueryTool(root, ep.Batfish))
	add(newNucleiScanTool(scanners, ep.Nuclei))
	add(newNmapScanTool(scanners, ep.Nmap))
	add(newSqliCheckTool(scanners, ep.Sqli))
	add(newFfufFuzzTool(scanners, ep.Ffuf))
	add(newSearchsploitLookupTool(scanners))
	add(newWebCrawlTool(scanners, ep.WebCrawl))
	add(newMITMProxyTool(scanners, ep.WebCrawl))
	add(newNetProbeTool(scanners, ep.NetProbe))
	add(newProwlerScanTool(scanners, ep.Cloud))
	add(newGarakScanTool(scanners, ep.Garak))
	add(newOsintLookupTool(scanners, ep.Osint))
	add(newSubfinderScanTool(scanners, ep.Osint))
	add(newMediaMetadataTool(root))
	add(newOsintBoardTool(root))
	nornir := nornirHost{h: scanners, ep: ep.Nornir}
	add(newNornirGetTool(nornir))
	add(newNornirChangeTool(nornir))
	add(newVolatilityInspectTool(root, ep.Volatility))
	add(newDiskInspectTool(root, ep.Disk))
	add(newPlasoTimelineTool(root, ep.Disk))
	add(newBlackboxWebTool(root))
	add(newWebInspectTool(root))
	add(newOOBProbeTool(root, ep.OOB))
	add(newBrowserScanTool(scanners, ep.Browser))
	reg.Add(newEngagementLogTool(root))
	reg.Add(newAutomatedRecordTool(root))
	reg.Add(newAutomatedTaxonomyTool())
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

// resolveRealConfinedPath resolves target inside root, evaluates symlinks on
// both root and target, and verifies the real path remains confined to root.
func resolveRealConfinedPath(root, target string) (abs, realTarget string, err error) {
	abs, ok := resolveConfinedPath(root, target)
	if !ok {
		return "", "", fmt.Errorf("%q: %w", target, ErrPathOutsideWorkspace)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("workspace: %w", err)
	}
	realTarget, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", fmt.Errorf("%q: %w", target, err)
	}
	if _, inside := resolveConfinedPath(realRoot, realTarget); !inside {
		return "", "", fmt.Errorf("%q: %w", target, ErrPathOutsideWorkspace)
	}
	return abs, realTarget, nil
}
