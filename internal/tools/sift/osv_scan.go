package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"reasonix/internal/safety/sandbox"
)

type osvScanTool struct {
	h     scannerHost
	intel IntelEndpoint
	ep    OSVEndpoint
}

// OSVEndpoint is where osv_scan's vulnerability databases live, which update_db alone may write.
type OSVEndpoint struct {
	CacheDir string
}

var (
	// ErrOSVCacheUnknown means update_db was asked but no cache directory could be named.
	ErrOSVCacheUnknown = errors.New("osv-scanner cache directory is unknown; set XDG_CACHE_HOME or HOME")
	// ErrOSVNoDatabase means an offline scan found no cached vulnerability database.
	ErrOSVNoDatabase = errors.New("no cached OSV database: retry with update_db=true")
	// ErrOSVNoSources means the path held no lockfile, SBOM or manifest osv-scanner reads.
	ErrOSVNoSources = errors.New("no supported lockfile, SBOM or manifest under the path")
)

// osv-scanner exits 1 when it found vulnerabilities, 127 on a scan error, & 128 when nothing was scannable.
const (
	osvExitVulns     = 1
	osvExitError     = 127
	osvExitNoSources = 128
)

// ResolveOSVCacheDir names the folder osv-scanner keeps its databases in: its own
// subfolder of the OS user cache directory, read through getenv.
func ResolveOSVCacheDir(getenv func(string) string) string {
	base := userCacheBase(getenv)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "osv-scalibr")
}

func newOSVScanTool(h scannerHost, intel IntelEndpoint, ep OSVEndpoint) *osvScanTool {
	return &osvScanTool{h: h, intel: intel, ep: ep}
}

func (t *osvScanTool) Name() string { return "osv_scan" }
func (t *osvScanTool) Description() string {
	return "Run OSV-Scanner over a workspace path or lockfile (no shell, no transitive resolution, no call analysis): finds known-vulnerable dependencies in lockfiles, SBOMs, & pinned manifests (go.mod, package-lock.json, poetry.lock, Cargo.lock, pom.xml, and others). Offline by default: compares against the cached OSV databases & fails with a clear cause when none is cached; set update_db=true to let it download them. Each CVE is marked from the locally cached CISA KEV catalogue & EPSS scores when present, & known-exploited findings are listed first."
}
func (t *osvScanTool) ReadOnly() bool { return true }
func (t *osvScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative directory (scanned recursively) or one lockfile/SBOM (default: workspace root)." },
    "update_db": { "type": "boolean", "description": "Allow OSV-Scanner to download the vulnerability databases for the ecosystems found (network). Default false." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 300)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type osvReport struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []osvPackage `json:"packages"`
	} `json:"results"`
}

// osvSourcePath shows a source relative to the workspace, since osv-scanner reports absolute paths.
func osvSourcePath(p, root string) string {
	if rel, err := filepath.Rel(root, p); err == nil && filepath.IsLocal(rel) {
		return filepath.ToSlash(rel)
	}
	return p
}

type osvPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []osvVuln `json:"vulnerabilities"`
	Groups          []struct {
		IDs         []string `json:"ids"`
		Aliases     []string `json:"aliases"`
		MaxSeverity string   `json:"max_severity"`
	} `json:"groups"`
}

type osvVuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (t *osvScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		UpdateDB    bool   `json:"update_db"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("osv_scan: invalid args: %w", err)
	}
	argv, err := t.argv(args.Path, args.UpdateDB)
	if err != nil {
		return "", fmt.Errorf("osv_scan: %w", err)
	}
	spec, err := t.cacheGrant(args.UpdateDB)
	if err != nil {
		return "", fmt.Errorf("osv_scan: %w", err)
	}
	res, err := t.h.runUnder(ctx, spec, "osv-scanner", argv, nil, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("osv_scan: %w", err)
	}
	switch res.exitCode {
	case 0, osvExitVulns:
	case osvExitNoSources:
		return "", fmt.Errorf("osv_scan: %w", ErrOSVNoSources)
	case osvExitError:
		if !args.UpdateDB {
			return "", fmt.Errorf("osv_scan: %w (exit %d): %s", ErrOSVNoDatabase, res.exitCode, stderrTail(res.stderr))
		}
		return "", fmt.Errorf("osv_scan: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	default:
		return "", fmt.Errorf("osv_scan: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	var rep osvReport
	if err := json.Unmarshal(res.stdout, &rep); err != nil {
		return "", fmt.Errorf("osv_scan: %w (exit %d, stdout truncated=%t): %s", ErrScannerOutput, res.exitCode, res.truncated, stderrTail(res.stderr))
	}
	return capRender(renderOSV(rep, clampCount(args.MaxFindings, 50, 300), t.intel, t.h.root)), nil
}

func (t *osvScanTool) argv(path string, updateDB bool) ([]string, error) {
	target, err := t.h.confine(path, ".")
	if err != nil {
		return nil, err
	}
	argv := []string{"scan", "source", "--format", "json", "--no-resolve", "--no-call-analysis", "go", "--verbosity", "error"}
	if updateDB {
		argv = append(argv, "--offline-vulnerabilities", "--download-offline-databases")
	} else {
		argv = append(argv, "--offline")
	}
	abs := filepath.Join(t.h.root, target)
	if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
		return append(argv, "-L", target), nil
	}
	return append(argv, "-r", target), nil
}

// cacheGrant makes the database cache writable only when update_db asks for a
// download: HOME is read-only in the sandbox, & an offline scan only reads it.
func (t *osvScanTool) cacheGrant(updateDB bool) (sandbox.Spec, error) {
	if !updateDB {
		return t.h.sb, nil
	}
	dir := t.ep.CacheDir
	if dir == "" {
		return sandbox.Spec{}, ErrOSVCacheUnknown
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return sandbox.Spec{}, err
	}
	spec := t.h.sb
	spec.WriteRoots = append(append([]string(nil), t.h.sb.WriteRoots...), dir)
	return spec, nil
}

// osvGroupID prefers a CVE id over the database's own, since the intel feeds are keyed by CVE.
func osvGroupID(ids, aliases []string) string {
	for _, s := range append(append([]string(nil), aliases...), ids...) {
		if strings.HasPrefix(strings.ToUpper(s), "CVE-") {
			return strings.ToUpper(s)
		}
	}
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

// osvSeverity buckets a CVSS base score the way NVD does; an unscored group is UNKNOWN.
func osvSeverity(score string) string {
	f, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	switch {
	case err != nil || f <= 0:
		return "UNKNOWN"
	case f >= 9:
		return "CRITICAL"
	case f >= 7:
		return "HIGH"
	case f >= 4:
		return "MEDIUM"
	}
	return "LOW"
}

// osvFixed lists the versions that fix a group for one package, from its advisories' ranges.
func osvFixed(p osvPackage, ids []string) string {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	seen := map[string]bool{}
	var fixed []string
	for _, v := range p.Vulnerabilities {
		if !want[v.ID] {
			continue
		}
		for _, a := range v.Affected {
			if a.Package.Name != p.Package.Name {
				continue
			}
			for _, r := range a.Ranges {
				for _, e := range r.Events {
					if e.Fixed != "" && !seen[e.Fixed] {
						seen[e.Fixed] = true
						fixed = append(fixed, e.Fixed)
					}
				}
			}
		}
	}
	if len(fixed) == 0 {
		return "no fix"
	}
	sort.Strings(fixed)
	if len(fixed) > 3 {
		fixed = append(fixed[:3], "…")
	}
	return strings.Join(fixed, ", ")
}

func renderOSV(rep osvReport, max int, intel IntelEndpoint, root string) string {
	var fs []trivyFinding
	packages := 0
	for _, r := range rep.Results {
		for _, p := range r.Packages {
			packages++
			titles := map[string]string{}
			for _, v := range p.Vulnerabilities {
				titles[v.ID] = v.Summary
			}
			for _, g := range p.Groups {
				id := osvGroupID(g.IDs, g.Aliases)
				title := ""
				for _, gid := range g.IDs {
					if titles[gid] != "" {
						title = titles[gid]
						break
					}
				}
				fs = append(fs, trivyFinding{severity: osvSeverity(g.MaxSeverity), id: id,
					line: fmt.Sprintf("%s %s %s@%s (fixed: %s): %s", id, osvSourcePath(r.Source.Path, root), p.Package.Name, p.Package.Version, osvFixed(p, g.IDs), oneLine(title, 160))})
			}
		}
	}
	summary := annotateIntel(fs, intel)
	sort.SliceStable(fs, func(i, j int) bool { return trivyBefore(fs[i], fs[j]) })
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.severity]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "osv_scan: %d vulnerabilities in %d packages across %d sources (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d)\n",
		len(fs), packages, len(rep.Results), counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"], counts["UNKNOWN"])
	if summary != "" {
		b.WriteString(summary + "\n")
	}
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "... %d more findings not listed (raise max_findings or narrow path)\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s%s\n", f.severity, f.line, f.intel.label())
	}
	return b.String()
}
