package sift

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ErrRuleSource: a rule source the host will not hand to semgrep (URLs, "auto").
var ErrRuleSource = errors.New("unsupported semgrep rule source")

var semgrepPack = regexp.MustCompile(`^p/[a-z0-9][a-z0-9._-]{0,63}$`)

type semgrepScanTool struct{ h scannerHost }

func newSemgrepScanTool(h scannerHost) *semgrepScanTool { return &semgrepScanTool{h: h} }

func (t *semgrepScanTool) Name() string { return "semgrep_scan" }
func (t *semgrepScanTool) Description() string {
	return "Run Semgrep SAST over a workspace path (metrics and version checks off, no shell). Rules come from a workspace rules file/dir or a Semgrep Registry pack such as p/default, p/owasp-top-ten, p/secrets (packs are downloaded from semgrep.dev). Returns findings as severity, rule id, path:line and message."
}
func (t *semgrepScanTool) ReadOnly() bool { return true }
func (t *semgrepScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative file or directory to scan (default: workspace root)." },
    "config": { "type": "string", "description": "Workspace rules file/dir, or a registry pack 'p/<name>'. Default: .semgrep.yml/.semgrep in the root, else p/default." },
    "severity": { "type": "string", "enum": ["INFO", "WARNING", "ERROR"], "description": "Only report this severity." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 300)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type semgrepStringList []string

func (l *semgrepStringList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*l = nil
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s != "" {
			*l = []string{s}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	*l = list
	return nil
}

type semgrepMetadata struct {
	CWE        semgrepStringList `json:"cwe"`
	OWASP      semgrepStringList `json:"owasp"`
	Confidence string            `json:"confidence"`
	Category   string            `json:"category"`
}

type semgrepReport struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string          `json:"message"`
			Severity string          `json:"severity"`
			Metadata semgrepMetadata `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Level   string `json:"level"`
		Type    any    `json:"type"`
		Message string `json:"message"`
	} `json:"errors"`
}

func (t *semgrepScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		Config      string `json:"config"`
		Severity    string `json:"severity"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("semgrep_scan: invalid args: %w", err)
	}
	argv, err := t.argv(args.Path, args.Config, args.Severity)
	if err != nil {
		return "", fmt.Errorf("semgrep_scan: %w", err)
	}
	state, spec, cleanup, err := t.h.stateDir("sift-semgrep-")
	if err != nil {
		return "", fmt.Errorf("semgrep_scan: %w", err)
	}
	defer cleanup()
	// Semgrep saves settings on every run and exits 1 when it cannot.
	env := []string{"SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0",
		"SEMGREP_SETTINGS_FILE=" + filepath.Join(state, "settings.yml"), "SEMGREP_LOG_FILE=" + filepath.Join(state, "semgrep.log"),
		"SEMGREP_VERSION_CACHE_PATH=" + filepath.Join(state, "version")}
	res, err := t.h.runUnder(ctx, spec, "semgrep", argv, env, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("semgrep_scan: %w", err)
	}
	var rep semgrepReport
	if err := json.Unmarshal(res.stdout, &rep); err != nil {
		return "", fmt.Errorf("semgrep_scan: %w (exit %d, stdout truncated=%t): %s", ErrScannerOutput, res.exitCode, res.truncated, stderrTail(res.stderr))
	}
	return capRender(renderSemgrep(rep, clampCount(args.MaxFindings, 50, 300))), nil
}

func (t *semgrepScanTool) argv(path, config, severity string) ([]string, error) {
	target, err := t.h.confine(path, ".")
	if err != nil {
		return nil, err
	}
	cfg, err := t.ruleSource(config)
	if err != nil {
		return nil, err
	}
	argv := []string{"scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--config", cfg}
	switch severity {
	case "":
	case "INFO", "WARNING", "ERROR":
		argv = append(argv, "--severity", severity)
	default:
		return nil, fmt.Errorf("severity %q: want INFO, WARNING or ERROR", severity)
	}
	return append(argv, "--", target), nil
}

func (t *semgrepScanTool) ruleSource(config string) (string, error) {
	config = strings.TrimSpace(config)
	if config == "" {
		for _, c := range []string{".semgrep.yml", ".semgrep.yaml", ".semgrep"} {
			if _, err := os.Stat(filepath.Join(t.h.root, c)); err == nil {
				return t.h.confine(c, "")
			}
		}
		return "p/default", nil
	}
	if semgrepPack.MatchString(config) {
		return config, nil
	}
	if strings.Contains(config, "://") || config == "auto" || strings.HasPrefix(config, "r/") || strings.HasPrefix(config, "s/") {
		return "", fmt.Errorf("%q: %w (use a workspace rules path or a p/<pack>)", config, ErrRuleSource)
	}
	return t.h.confine(config, "")
}

func renderSemgrep(rep semgrepReport, max int) string {
	sort.SliceStable(rep.Results, func(i, j int) bool {
		return severityRank(rep.Results[i].Extra.Severity) > severityRank(rep.Results[j].Extra.Severity)
	})
	counts := map[string]int{}
	for _, r := range rep.Results {
		counts[strings.ToUpper(r.Extra.Severity)]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "semgrep_scan: %d findings (ERROR=%d WARNING=%d INFO=%d), %d scan errors\n",
		len(rep.Results), counts["ERROR"], counts["WARNING"], counts["INFO"], len(rep.Errors))
	for i, r := range rep.Results {
		if i == max {
			fmt.Fprintf(&b, "... %d more findings not listed (raise max_findings or narrow path)\n", len(rep.Results)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s%s %s:%d: %s\n", strings.ToUpper(r.Extra.Severity), r.CheckID, semgrepMetaNote(r.Extra.Metadata), r.Path, r.Start.Line, oneLine(r.Extra.Message, 240))
	}
	for i, e := range rep.Errors {
		if i == 5 {
			fmt.Fprintf(&b, "... %d more scan errors\n", len(rep.Errors)-5)
			break
		}
		fmt.Fprintf(&b, "- scan error (%s): %s\n", e.Level, oneLine(e.Message, 240))
	}
	return b.String()
}

func semgrepMetaNote(m semgrepMetadata) string {
	var parts []string
	if len(m.CWE) > 0 {
		cwes := make([]string, 0, len(m.CWE))
		for _, c := range m.CWE {
			cwes = append(cwes, shortCWE(c))
		}
		parts = append(parts, strings.Join(cwes, ", "))
	}
	if len(m.OWASP) > 0 {
		parts = append(parts, strings.Join(m.OWASP, ", "))
	}
	if m.Confidence != "" {
		parts = append(parts, "confidence "+strings.ToUpper(m.Confidence))
	}
	if m.Category != "" {
		parts = append(parts, "category "+m.Category)
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, "; ") + "]"
}

func shortCWE(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(strings.ToUpper(s), "CWE-") {
		return s
	}
	if i := strings.Index(s, ":"); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 5
	case "HIGH", "ERROR":
		return 4
	case "MEDIUM", "WARNING":
		return 3
	case "LOW", "INFO":
		return 2
	}
	return 1
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
