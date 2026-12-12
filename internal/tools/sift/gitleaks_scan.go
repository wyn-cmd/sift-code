package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type gitleaksScanTool struct{ h scannerHost }

func newGitleaksScanTool(h scannerHost) *gitleaksScanTool { return &gitleaksScanTool{h: h} }

func (t *gitleaksScanTool) Name() string { return "gitleaks_scan" }
func (t *gitleaksScanTool) Description() string {
	return "Run Gitleaks over a workspace path (no shell, secrets redacted by Gitleaks before they leave it). mode=git scans every commit in the repository's history, so it finds secrets that were committed and later deleted; mode=dir scans the files as they are now. Honours the repository's own .gitleaks.toml. Reports rule, file, line, and for git mode the commit and date, never the secret."
}
func (t *gitleaksScanTool) ReadOnly() bool { return true }
func (t *gitleaksScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative repository or directory (default: workspace root)." },
    "mode": { "type": "string", "enum": ["git", "dir"], "description": "git: whole commit history (default); dir: current files only." },
    "max_commits": { "type": "integer", "description": "git mode only: scan at most this many most recent commits (default all)." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 300)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type gitleaksFinding struct {
	RuleID      string  `json:"RuleID"`
	Description string  `json:"Description"`
	File        string  `json:"File"`
	StartLine   int     `json:"StartLine"`
	Commit      string  `json:"Commit"`
	Date        string  `json:"Date"`
	Entropy     float64 `json:"Entropy"`
}

func (t *gitleaksScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		Mode        string `json:"mode"`
		MaxCommits  int    `json:"max_commits"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("gitleaks_scan: invalid args: %w", err)
	}
	argv, err := t.argv(args.Path, args.Mode, args.MaxCommits)
	if err != nil {
		return "", fmt.Errorf("gitleaks_scan: %w", err)
	}
	res, err := t.h.run(ctx, "gitleaks", argv, nil, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("gitleaks_scan: %w", err)
	}
	var fs []gitleaksFinding
	if err := json.Unmarshal(res.stdout, &fs); err != nil {
		return "", fmt.Errorf("gitleaks_scan: %w (exit %d; gitleaks 8.19 or newer is required for the git and dir commands): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	return capRender(renderGitleaks(fs, modeOr(args.Mode), clampCount(args.MaxFindings, 50, 300))), nil
}

func modeOr(m string) string {
	if m == "" {
		return "git"
	}
	return m
}

func (t *gitleaksScanTool) argv(path, mode string, maxCommits int) ([]string, error) {
	mode = modeOr(mode)
	if mode != "git" && mode != "dir" {
		return nil, fmt.Errorf("mode %q: want git or dir", mode)
	}
	target, err := t.h.confine(path, ".")
	if err != nil {
		return nil, err
	}
	argv := []string{mode, "--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--log-level", "error", "--exit-code", "0"}
	if maxCommits > 0 {
		if mode != "git" {
			return nil, fmt.Errorf("max_commits applies to git mode only")
		}
		argv = append(argv, "--log-opts", "--max-count="+strconv.Itoa(maxCommits))
	}
	return append(argv, "--", target), nil
}

func renderGitleaks(fs []gitleaksFinding, mode string, max int) string {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].StartLine < fs[j].StartLine
	})
	rules := map[string]int{}
	files := map[string]bool{}
	for _, f := range fs {
		rules[f.RuleID]++
		files[f.File] = true
	}
	var b strings.Builder
	fmt.Fprintf(&b, "gitleaks_scan (%s): %d findings in %d files", mode, len(fs), len(files))
	if len(rules) > 0 {
		ids := make([]string, 0, len(rules))
		for id := range rules {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = fmt.Sprintf("%s=%d", id, rules[id])
		}
		fmt.Fprintf(&b, " (%s)", strings.Join(parts, " "))
	}
	b.WriteString("\n")
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "... %d more findings not listed (raise max_findings or narrow path)\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "- %s %s:%d: %s", f.RuleID, f.File, f.StartLine, oneLine(f.Description, 120))
		if f.Commit != "" {
			c := f.Commit
			if len(c) > 12 {
				c = c[:12]
			}
			fmt.Fprintf(&b, " (commit %s, %s)", c, f.Date)
		}
		b.WriteString("\n")
	}
	return b.String()
}
