package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"reasonix/internal/safety/sandbox"
)

type trivyScanTool struct {
	h     scannerHost
	intel IntelEndpoint
	ep    TrivyEndpoint
}

// TrivyEndpoint is where trivy_scan's cache lives, which update_db alone may write.
type TrivyEndpoint struct {
	CacheDir string
}

// ErrTrivyCacheUnknown means update_db was asked but no cache directory could be named.
var ErrTrivyCacheUnknown = errors.New("trivy cache directory is unknown; set TRIVY_CACHE_DIR")

// ResolveTrivyCacheDir names the cache Trivy itself defaults to: TRIVY_CACHE_DIR,
// else the OS user cache directory's trivy folder, read through getenv.
func ResolveTrivyCacheDir(getenv func(string) string) string {
	if dir := strings.TrimSpace(getenv("TRIVY_CACHE_DIR")); dir != "" {
		return dir
	}
	if base := userCacheBase(getenv); base != "" {
		return filepath.Join(base, "trivy")
	}
	return ""
}

// userCacheBase is the OS user cache directory, read through getenv.
func userCacheBase(getenv func(string) string) string {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = getenv("LocalAppData")
	case "darwin", "ios":
		if home := getenv("HOME"); home != "" {
			base = filepath.Join(home, "Library", "Caches")
		}
	default:
		base = getenv("XDG_CACHE_HOME")
		if !filepath.IsAbs(base) {
			base = ""
			if home := getenv("HOME"); home != "" {
				base = filepath.Join(home, ".cache")
			}
		}
	}
	return strings.TrimSpace(base)
}

func newTrivyScanTool(h scannerHost, intel IntelEndpoint, ep TrivyEndpoint) *trivyScanTool {
	return &trivyScanTool{h: h, intel: intel, ep: ep}
}

func (t *trivyScanTool) Name() string { return "trivy_scan" }
func (t *trivyScanTool) Description() string {
	return "Run Trivy over a workspace path (no shell, telemetry off). mode=vuln (dependency CVEs), misconfig (IaC: Terraform, Kubernetes, Dockerfile, CloudFormation), secret, license, or sbom (CycloneDX component list). Offline by default: uses the cached vulnerability DB and fails with a clear cause when none is cached; set update_db=true to let Trivy download it. In vuln mode each CVE is marked from the locally cached CISA KEV catalogue and EPSS scores when present, and known-exploited findings are listed first."
}
func (t *trivyScanTool) ReadOnly() bool { return true }
func (t *trivyScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative file or directory (default: workspace root)." },
    "mode": { "type": "string", "enum": ["vuln", "misconfig", "secret", "license", "sbom"], "description": "What to scan for (default: vuln)." },
    "severity": { "type": "array", "items": { "type": "string", "enum": ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"] }, "description": "Only report these severities." },
    "update_db": { "type": "boolean", "description": "Allow Trivy to download/update its vulnerability DB and checks bundle (network). Default false." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 300)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID            string `json:"ID"`
			Title         string `json:"Title"`
			Severity      string `json:"Severity"`
			Message       string `json:"Message"`
			Status        string `json:"Status"`
			CauseMetadata struct {
				StartLine int `json:"StartLine"`
			} `json:"CauseMetadata"`
		} `json:"Misconfigurations"`
		Secrets []struct {
			RuleID    string `json:"RuleID"`
			Severity  string `json:"Severity"`
			Title     string `json:"Title"`
			StartLine int    `json:"StartLine"`
		} `json:"Secrets"`
		Licenses []struct {
			Severity string `json:"Severity"`
			Category string `json:"Category"`
			PkgName  string `json:"PkgName"`
			Name     string `json:"Name"`
			FilePath string `json:"FilePath"`
		} `json:"Licenses"`
	} `json:"Results"`
}

type cycloneDX struct {
	Components []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"components"`
}

type trivyFinding struct {
	severity, line string
	id             string
	intel          intelInfo
}

func (t *trivyScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string   `json:"path"`
		Mode        string   `json:"mode"`
		Severity    []string `json:"severity"`
		UpdateDB    bool     `json:"update_db"`
		MaxFindings int      `json:"max_findings"`
		TimeoutSec  int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("trivy_scan: invalid args: %w", err)
	}
	if args.Mode == "" {
		args.Mode = "vuln"
	}
	argv, err := t.argv(args.Path, args.Mode, args.Severity)
	if err != nil {
		return "", fmt.Errorf("trivy_scan: %w", err)
	}
	spec, env, err := t.cacheGrant(args.UpdateDB)
	if err != nil {
		return "", fmt.Errorf("trivy_scan: %w", err)
	}
	res, err := t.h.runUnder(ctx, spec, "trivy", argv, env, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("trivy_scan: %w", err)
	}
	max := clampCount(args.MaxFindings, 50, 300)
	if args.Mode == "sbom" {
		var bom cycloneDX
		if err := json.Unmarshal(res.stdout, &bom); err != nil {
			return "", t.outputErr(res, args.UpdateDB)
		}
		return capRender(renderSBOM(bom, max)), nil
	}
	var rep trivyReport
	if err := json.Unmarshal(res.stdout, &rep); err != nil {
		return "", t.outputErr(res, args.UpdateDB)
	}
	return capRender(renderTrivy(rep, args.Mode, max, t.intel)), nil
}

func (t *trivyScanTool) outputErr(res scannerResult, updateDB bool) error {
	hint := ""
	if !updateDB {
		hint = " (offline mode: if no DB/checks are cached, retry with update_db=true)"
	}
	return fmt.Errorf("trivy_scan: %w (exit %d)%s: %s", ErrScannerOutput, res.exitCode, hint, stderrTail(res.stderr))
}

func (t *trivyScanTool) argv(path, mode string, severity []string) ([]string, error) {
	target, err := t.h.confine(path, ".")
	if err != nil {
		return nil, err
	}
	argv := []string{"fs", "--quiet"}
	switch mode {
	case "vuln", "misconfig", "secret", "license":
		argv = append(argv, "--format", "json", "--scanners", mode)
	case "sbom":
		argv = append(argv, "--format", "cyclonedx")
	default:
		return nil, fmt.Errorf("mode %q: want vuln, misconfig, secret, license or sbom", mode)
	}
	if len(severity) > 0 {
		for _, s := range severity {
			switch s {
			case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
			default:
				return nil, fmt.Errorf("severity %q: want UNKNOWN, LOW, MEDIUM, HIGH or CRITICAL", s)
			}
		}
		argv = append(argv, "--severity", strings.Join(severity, ","))
	}
	return append(argv, "--", target), nil
}

// trivyEnv sets options through TRIVY_* variables so a Trivy release that
// predates one of them ignores it instead of rejecting an unknown flag.
// cacheGrant makes Trivy's cache writable only when update_db asks for a
// download: HOME is read-only in the sandbox, and an offline scan only reads it.
func (t *trivyScanTool) cacheGrant(updateDB bool) (sandbox.Spec, []string, error) {
	env := trivyEnv(updateDB)
	if !updateDB {
		return t.h.sb, env, nil
	}
	dir := t.ep.CacheDir
	if dir == "" {
		return sandbox.Spec{}, nil, ErrTrivyCacheUnknown
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return sandbox.Spec{}, nil, err
	}
	spec := t.h.sb
	spec.WriteRoots = append(append([]string(nil), t.h.sb.WriteRoots...), dir)
	return spec, append(env, "TRIVY_CACHE_DIR="+dir), nil
}

func trivyEnv(updateDB bool) []string {
	env := []string{"TRIVY_DISABLE_TELEMETRY=true", "TRIVY_SKIP_VERSION_CHECK=true", "TRIVY_NO_PROGRESS=true"}
	if !updateDB {
		env = append(env, "TRIVY_SKIP_DB_UPDATE=true", "TRIVY_SKIP_JAVA_DB_UPDATE=true", "TRIVY_SKIP_CHECK_UPDATE=true", "TRIVY_OFFLINE_SCAN=true")
	}
	return env
}

func renderTrivy(rep trivyReport, mode string, max int, intel IntelEndpoint) string {
	var fs []trivyFinding
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			fix := v.FixedVersion
			if fix == "" {
				fix = "no fix"
			}
			fs = append(fs, trivyFinding{severity: v.Severity, id: v.VulnerabilityID, line: fmt.Sprintf("%s %s %s@%s (fixed: %s): %s", v.VulnerabilityID, r.Target, v.PkgName, v.InstalledVersion, fix, oneLine(v.Title, 160))})
		}
		for _, m := range r.Misconfigurations {
			if m.Status == "PASS" {
				continue
			}
			fs = append(fs, trivyFinding{severity: m.Severity, line: fmt.Sprintf("%s %s:%d: %s - %s", m.ID, r.Target, m.CauseMetadata.StartLine, oneLine(m.Title, 120), oneLine(m.Message, 160))})
		}
		for _, s := range r.Secrets {
			fs = append(fs, trivyFinding{severity: s.Severity, line: fmt.Sprintf("%s %s:%d: %s", s.RuleID, r.Target, s.StartLine, oneLine(s.Title, 160))})
		}
		for _, l := range r.Licenses {
			where := l.FilePath
			if where == "" {
				where = r.Target
			}
			fs = append(fs, trivyFinding{severity: l.Severity, line: fmt.Sprintf("%s (%s) %s in %s", l.Name, l.Category, l.PkgName, where)})
		}
	}
	summary := ""
	if mode == "vuln" {
		summary = annotateIntel(fs, intel)
	}
	sort.SliceStable(fs, func(i, j int) bool { return trivyBefore(fs[i], fs[j]) })
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.severity]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "trivy_scan (%s): %d findings across %d targets (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d)\n",
		mode, len(fs), len(rep.Results), counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"], counts["UNKNOWN"])
	if summary != "" {
		b.WriteString(summary + "\n")
	}
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "... %d more findings not listed (raise max_findings, filter severity or narrow path)\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s%s\n", f.severity, f.line, f.intel.label())
	}
	return b.String()
}

// annotateIntel marks each CVE from the cached feeds and returns the summary line.
func annotateIntel(fs []trivyFinding, intel IntelEndpoint) string {
	var ids []string
	for _, f := range fs {
		if strings.HasPrefix(f.id, "CVE-") {
			ids = append(ids, f.id)
		}
	}
	found, st := intel.lookup(ids)
	kev := 0
	for i := range fs {
		fs[i].intel = found[strings.ToUpper(fs[i].id)]
		if fs[i].intel.kev {
			kev++
		}
	}
	line := intelSummary(st)
	if st.KEVVersion != "" {
		line += fmt.Sprintf("; %d findings are known exploited", kev)
	}
	return line
}

// trivyBefore orders known-exploited findings first, then by severity, then by EPSS.
func trivyBefore(a, b trivyFinding) bool {
	if a.intel.kev != b.intel.kev {
		return a.intel.kev
	}
	if ra, rb := severityRank(a.severity), severityRank(b.severity); ra != rb {
		return ra > rb
	}
	return a.intel.epss > b.intel.epss
}

func renderSBOM(bom cycloneDX, max int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "trivy_scan (sbom): %d components (CycloneDX)\n", len(bom.Components))
	for i, c := range bom.Components {
		if i == max {
			fmt.Fprintf(&b, "... %d more components not listed\n", len(bom.Components)-max)
			break
		}
		id := c.Purl
		if id == "" {
			id = c.Name + "@" + c.Version
		}
		fmt.Fprintf(&b, "- %s %s\n", c.Type, id)
	}
	return b.String()
}
