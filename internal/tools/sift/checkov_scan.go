package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type checkovScanTool struct{ h scannerHost }

func newCheckovScanTool(h scannerHost) *checkovScanTool { return &checkovScanTool{h: h} }

// checkovFrameworks are the infrastructure-as-code frameworks checkov_scan may be limited to.
// The scanner's own default also runs its package, image, secret, & SAST engines, which
// need a network or duplicate other tools here.
var checkovFrameworks = []string{"terraform", "terraform_json", "terraform_plan", "cloudformation", "kubernetes", "dockerfile",
	"helm", "kustomize", "arm", "bicep", "serverless", "ansible", "github_actions", "gitlab_ci"}

func (t *checkovScanTool) Name() string { return "checkov_scan" }
func (t *checkovScanTool) Description() string {
	return "Run Checkov over infrastructure-as-code in a workspace path (no shell, no network, no policy downloads): Terraform and Terraform plan JSON (export it with terraform show -json), CloudFormation, Kubernetes, Helm, Kustomize, Dockerfile, ARM, Bicep, Serverless, Ansible, GitHub Actions, GitLab CI. Lists failed checks as check id, path:line, resource, and name, and states how many files could not be parsed, which Checkov otherwise reports as a clean run."
}
func (t *checkovScanTool) ReadOnly() bool { return true }
func (t *checkovScanTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"path":         map[string]any{"type": "string", "description": "Workspace-relative directory (scanned recursively) or one IaC file (default: workspace root)."},
			"framework":    map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": checkovFrameworks}, "description": "Only run these frameworks (default: all infrastructure-as-code frameworks)."},
			"max_findings": map[string]any{"type": "integer", "description": "Findings to list (default 50, max 300)."},
			"timeout_sec":  map[string]any{"type": "integer", "description": "Timeout in seconds (default 300, max 900)."},
		},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

type checkovReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		Failed []struct {
			CheckID   string  `json:"check_id"`
			CheckName string  `json:"check_name"`
			FilePath  string  `json:"file_path"`
			Lines     []int   `json:"file_line_range"`
			Resource  string  `json:"resource"`
			Severity  *string `json:"severity"`
		} `json:"failed_checks"`
	} `json:"results"`
	Summary struct {
		Passed        int    `json:"passed"`
		Failed        int    `json:"failed"`
		ParsingErrors int    `json:"parsing_errors"`
		Version       string `json:"checkov_version"`
	} `json:"summary"`
}

func (t *checkovScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string   `json:"path"`
		Framework   []string `json:"framework"`
		MaxFindings int      `json:"max_findings"`
		TimeoutSec  int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("checkov_scan: invalid args: %w", err)
	}
	target, argv, err := t.argv(args.Path, args.Framework)
	if err != nil {
		return "", fmt.Errorf("checkov_scan: %w", err)
	}
	// Checkov needs no network, so the run gets none where the OS sandbox can take it away.
	spec := t.h.sb
	spec.Network = false
	res, err := t.h.runUnder(ctx, spec, "checkov", argv, []string{"BC_SKIP_MAPPING=TRUE"}, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("checkov_scan: %w", err)
	}
	reports, err := parseCheckov(res.stdout)
	if err != nil {
		return "", fmt.Errorf("checkov_scan: %w (exit %d, stdout truncated=%t): %s", ErrScannerOutput, res.exitCode, res.truncated, stderrTail(res.stderr))
	}
	return capRender(renderCheckov(reports, target, clampCount(args.MaxFindings, 50, 300))), nil
}

func (t *checkovScanTool) argv(path string, frameworks []string) (target string, argv []string, err error) {
	target, err = t.h.confine(path, ".")
	if err != nil {
		return "", nil, err
	}
	for _, f := range frameworks {
		if !slices.Contains(checkovFrameworks, f) {
			return "", nil, fmt.Errorf("framework %q: want one of %s", f, strings.Join(checkovFrameworks, ", "))
		}
	}
	if len(frameworks) == 0 {
		frameworks = checkovFrameworks
	}
	argv = []string{"--output", "json", "--quiet", "--compact", "--skip-download", "--framework", strings.Join(frameworks, ",")}
	flag := "-d"
	if fi, err := os.Stat(filepath.Join(t.h.root, target)); err == nil && !fi.IsDir() {
		flag = "-f"
	}
	return target, append(argv, flag, target), nil
}

// parseCheckov reads Checkov's JSON, which is a list with one report per framework, one
// report alone, or a bare summary when nothing was scannable.
func parseCheckov(out []byte) ([]checkovReport, error) {
	var many []checkovReport
	if err := json.Unmarshal(out, &many); err == nil {
		return many, nil
	}
	var one checkovReport
	if err := json.Unmarshal(out, &one); err != nil {
		return nil, err
	}
	if one.CheckType == "" && one.Summary.Version == "" {
		var bare struct {
			Passed, Failed, ParsingErrors int
			Version                       string `json:"checkov_version"`
		}
		if err := json.Unmarshal(out, &bare); err != nil {
			return nil, err
		}
		one.CheckType, one.Summary.Version = "none", bare.Version
	}
	return []checkovReport{one}, nil
}

func renderCheckov(reports []checkovReport, target string, max int) string {
	type finding struct{ severity, line string }
	var fs []finding
	var failed, passed, unparsed int
	var perFramework []string
	for _, r := range reports {
		failed += r.Summary.Failed
		passed += r.Summary.Passed
		unparsed += r.Summary.ParsingErrors
		perFramework = append(perFramework, fmt.Sprintf("%s %d failed/%d passed", r.CheckType, r.Summary.Failed, r.Summary.Passed))
		for _, c := range r.Results.Failed {
			where := filepath.ToSlash(filepath.Join(target, strings.TrimPrefix(c.FilePath, "/")))
			if len(c.Lines) == 2 {
				where += fmt.Sprintf(":%d-%d", c.Lines[0], c.Lines[1])
			}
			sev := "FAILED"
			if c.Severity != nil && *c.Severity != "" {
				sev = strings.ToUpper(*c.Severity)
			}
			fs = append(fs, finding{sev, fmt.Sprintf("%s %s %s: %s", c.CheckID, where, c.Resource, oneLine(c.CheckName, 160))})
		}
	}
	sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].severity) > severityRank(fs[j].severity) })
	var b strings.Builder
	fmt.Fprintf(&b, "checkov_scan: %d failed checks, %d passed", failed, passed)
	if len(perFramework) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(perFramework, "; "))
	}
	b.WriteString("\n")
	if unparsed > 0 {
		fmt.Fprintf(&b, "WARNING: %d files could not be parsed & were not checked, so a clean result does not cover them\n", unparsed)
	}
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "... %d more failed checks not listed (raise max_findings, set framework or narrow path)\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s\n", f.severity, f.line)
	}
	return b.String()
}
