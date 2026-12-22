package sift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// ErrReportRejected means report_export refused its findings before writing anything.
var ErrReportRejected = errors.New("report refused")

const (
	reportMaxFindings = 500
	reportMaxText     = 4000
	reportMaxEvidence = 20
)

var (
	reportSeverities = []string{"critical", "high", "medium", "low", "info"}
	reportCWE        = regexp.MustCompile(`^CWE-\d{1,5}$`)
	reportAttack     = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	reportSlug       = regexp.MustCompile(`[^a-z0-9]+`)
)

// reportExportTool writes findings the model has already established as SARIF
// & Markdown under .sift/reports, hashing the evidence files they cite. It
// writes only there, & never reads outside the workspace.
type reportExportTool struct {
	root string
	now  func() time.Time
}

func newReportExportTool(root string) *reportExportTool {
	return &reportExportTool{root: root, now: time.Now}
}

func (t *reportExportTool) Name() string   { return "report_export" }
func (t *reportExportTool) ReadOnly() bool { return false }
func (t *reportExportTool) Description() string {
	return "Write a findings report as SARIF 2.1.0 and/or Markdown under .sift/reports/ in the workspace, from findings you pass in. Each finding has a title, severity, and optionally a description, remediation, file and line (or a target such as a host), CWE ids (CWE-79), ATT&CK technique ids (T1190, T1059.001), and evidence_files, which are hashed with SHA-256 for chain of custody. The tool validates ids and severities and records only what you pass: it finds nothing itself. Returns the report paths and their hashes."
}
func (t *reportExportTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["findings"],
  "properties": {
    "name": { "type": "string", "description": "Report name, used in the file name (default findings)." },
    "format": { "type": "string", "enum": ["both", "sarif", "markdown"], "description": "Output format (default both)." },
    "scope": { "type": "string", "description": "What was assessed, shown in the Markdown report." },
    "not_tested": { "type": "string", "description": "What was not covered, shown in the Markdown report." },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["title", "severity"],
        "properties": {
          "title": { "type": "string" },
          "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
          "confidence": { "type": "string", "enum": ["high", "medium", "low"] },
          "description": { "type": "string" },
          "remediation": { "type": "string" },
          "file": { "type": "string", "description": "Workspace-relative file the finding is in." },
          "line": { "type": "integer" },
          "target": { "type": "string", "description": "Host, URL or other non-file location." },
          "cwe": { "type": "array", "items": { "type": "string" } },
          "attack": { "type": "array", "items": { "type": "string" } },
          "evidence_files": { "type": "array", "items": { "type": "string" }, "description": "Workspace files to hash." }
        }
      }
    }
  }
}`)
}

type reportFinding struct {
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Target      string   `json:"target"`
	CWE         []string `json:"cwe"`
	Attack      []string `json:"attack"`
	Evidence    []string `json:"evidence_files"`

	ruleID   string
	hashes   []evidenceHash
	location string
}

type evidenceHash struct{ Path, SHA256 string }

type reportArgs struct {
	Name      string          `json:"name"`
	Format    string          `json:"format"`
	Scope     string          `json:"scope"`
	NotTested string          `json:"not_tested"`
	Findings  []reportFinding `json:"findings"`
}

func (t *reportExportTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a reportArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("report_export: invalid args: %w", err)
	}
	format := strings.ToLower(strings.TrimSpace(a.Format))
	if format == "" {
		format = "both"
	}
	if format != "both" && format != "sarif" && format != "markdown" {
		return "", fmt.Errorf("report_export: %w: format must be both, sarif or markdown", ErrReportRejected)
	}
	if len(a.Findings) == 0 || len(a.Findings) > reportMaxFindings {
		return "", fmt.Errorf("report_export: %w: pass between 1 and %d findings", ErrReportRejected, reportMaxFindings)
	}
	host := scannerHost{root: t.root}
	for i := range a.Findings {
		if err := t.prepare(ctx, host, i, &a.Findings[i]); err != nil {
			return "", fmt.Errorf("report_export: finding %d: %w", i+1, err)
		}
	}
	sortFindings(a.Findings)
	slug := strings.Trim(reportSlug.ReplaceAllString(strings.ToLower(a.Name), "-"), "-")
	if slug == "" {
		slug = "findings"
	}
	if len(slug) > 60 {
		slug = slug[:60]
	}
	stamp := t.now().UTC()
	base := filepath.Join(".sift", "reports", slug+"-"+stamp.Format("20060102T150405Z"))
	var written []string
	if format != "markdown" {
		doc, err := json.MarshalIndent(buildSARIF(a.Findings), "", "  ")
		if err != nil {
			return "", fmt.Errorf("report_export: %w", err)
		}
		written = append(written, base+".sarif")
		if err := t.write(ctx, base+".sarif", doc); err != nil {
			return "", err
		}
	}
	if format != "sarif" {
		written = append(written, base+".md")
		if err := t.write(ctx, base+".md", []byte(renderReportMarkdown(a, stamp))); err != nil {
			return "", err
		}
	}
	if layer, ok := buildAttackNavigatorLayer(a.Findings, a.Name, stamp); ok {
		doc, err := json.MarshalIndent(layer, "", "  ")
		if err != nil {
			return "", fmt.Errorf("report_export: %w", err)
		}
		written = append(written, base+"-attack-navigator.json")
		if err := t.write(ctx, base+"-attack-navigator.json", doc); err != nil {
			return "", err
		}
	}
	return t.summary(a.Findings, written)
}

func (t *reportExportTool) prepare(ctx context.Context, host scannerHost, i int, f *reportFinding) error {
	f.Title, f.Severity = strings.TrimSpace(f.Title), strings.ToLower(strings.TrimSpace(f.Severity))
	f.Confidence = strings.ToLower(strings.TrimSpace(f.Confidence))
	switch {
	case f.Title == "":
		return fmt.Errorf("%w: a title is required", ErrReportRejected)
	case !slices.Contains(reportSeverities, f.Severity):
		return fmt.Errorf("%w: severity %q must be one of %s", ErrReportRejected, f.Severity, strings.Join(reportSeverities, ", "))
	case f.Confidence != "" && !slices.Contains([]string{"high", "medium", "low"}, f.Confidence):
		return fmt.Errorf("%w: confidence %q must be high, medium or low", ErrReportRejected, f.Confidence)
	case len(f.Title) > 300 || len(f.Description) > reportMaxText || len(f.Remediation) > reportMaxText:
		return fmt.Errorf("%w: text is too long (title 300, other fields %d characters)", ErrReportRejected, reportMaxText)
	case len(f.Evidence) > reportMaxEvidence:
		return fmt.Errorf("%w: at most %d evidence files per finding", ErrReportRejected, reportMaxEvidence)
	}
	f.CWE, f.Attack = normaliseIDs(f.CWE, strings.ToUpper), normaliseIDs(f.Attack, strings.ToUpper)
	for _, id := range f.CWE {
		if !reportCWE.MatchString(id) {
			return fmt.Errorf("%w: %q is not a CWE id such as CWE-79", ErrReportRejected, id)
		}
	}
	for _, id := range f.Attack {
		if !reportAttack.MatchString(id) {
			return fmt.Errorf("%w: %q is not an ATT&CK technique id such as T1190 or T1059.001", ErrReportRejected, id)
		}
	}
	f.location = strings.TrimSpace(f.Target)
	if strings.TrimSpace(f.File) != "" {
		rel, err := host.confine(f.File, "")
		if err != nil {
			return err
		}
		f.File = filepath.ToSlash(strings.TrimPrefix(rel, "./"))
		f.location = f.File
		if f.Line > 0 {
			f.location += fmt.Sprintf(":%d", f.Line)
		}
	}
	f.ruleID = fmt.Sprintf("sift-%s", strings.Trim(reportSlug.ReplaceAllString(strings.ToLower(f.Title), "-"), "-"))
	if len(f.ruleID) > 80 {
		f.ruleID = f.ruleID[:80]
	}
	for _, p := range f.Evidence {
		rel, err := host.confine(p, "")
		if err != nil {
			return fmt.Errorf("evidence %q: %w", p, err)
		}
		sum, err := sha256File(ctx, filepath.Join(t.root, rel))
		if err != nil {
			return fmt.Errorf("evidence %q: %w", p, err)
		}
		f.hashes = append(f.hashes, evidenceHash{Path: filepath.ToSlash(strings.TrimPrefix(rel, "./")), SHA256: sum})
	}
	return nil
}

func normaliseIDs(ids []string, fn func(string) string) []string {
	var out []string
	for _, id := range ids {
		if id = fn(strings.TrimSpace(id)); id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func sortFindings(fs []reportFinding) {
	rank := func(s string) int { return slices.Index(reportSeverities, s) }
	sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i].Severity) < rank(fs[j].Severity) })
}

func sha256File(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.IsDir() {
		return "", errors.New("not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: ctx, r: f}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (t *reportExportTool) write(ctx context.Context, rel string, doc []byte) error {
	abs := filepath.Join(t.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return fmt.Errorf("report_export: %w", err)
	}
	if err := os.WriteFile(abs, doc, 0o600); err != nil {
		return fmt.Errorf("report_export: %w", err)
	}
	newLedger(t.root).artifactFor(ctx, "report_export", "", rel, doc)
	return nil
}

func (t *reportExportTool) summary(fs []reportFinding, written []string) (string, error) {
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	var parts []string
	for _, s := range reportSeverities {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "report_export: %d findings (%s)\n", len(fs), strings.Join(parts, ", "))
	for _, rel := range written {
		doc, err := os.ReadFile(filepath.Join(t.root, rel))
		if err != nil {
			return "", fmt.Errorf("report_export: %w", err)
		}
		sum := sha256.Sum256(doc)
		fmt.Fprintf(&b, "wrote %s (sha256 %s)\n", filepath.ToSlash(rel), hex.EncodeToString(sum[:]))
	}
	return b.String(), nil
}
