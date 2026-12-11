package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type yaraScanTool struct{ h scannerHost }

func newYaraScanTool(h scannerHost) *yaraScanTool { return &yaraScanTool{h: h} }

func (t *yaraScanTool) Name() string { return "yara_scan" }
func (t *yaraScanTool) Description() string {
	return "Match YARA rules (a workspace .yar/.yara file) against a workspace file or directory with the yara CLI (4.x; no shell, symlinks not followed). Returns rule -> file matches, optionally with matched string offsets. Use during incident triage on samples, dumps or artifacts; never executes them."
}
func (t *yaraScanTool) ReadOnly() bool { return true }
func (t *yaraScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["rules"],
  "properties": {
    "rules": { "type": "string", "description": "Workspace-relative YARA rules file." },
    "path": { "type": "string", "description": "Workspace-relative file or directory to scan (default: workspace root)." },
    "recursive": { "type": "boolean", "description": "Recurse into directories (default true)." },
    "show_strings": { "type": "boolean", "description": "Include matched string ids and offsets (default false)." },
    "max_matches": { "type": "integer", "description": "Matches to list (default 100, max 500)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 120, max 600)." }
  }
}`)
}

type yaraMatch struct {
	rule, file string
	strs       []string
}

func (t *yaraScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Rules       string `json:"rules"`
		Path        string `json:"path"`
		Recursive   *bool  `json:"recursive"`
		ShowStrings bool   `json:"show_strings"`
		MaxMatches  int    `json:"max_matches"`
		TimeoutSec  int    `json:"timeout_sec"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("yara_scan: invalid args: %w", err)
	}
	recursive := args.Recursive == nil || *args.Recursive
	argv, err := t.argv(args.Rules, args.Path, recursive, args.ShowStrings)
	if err != nil {
		return "", fmt.Errorf("yara_scan: %w", err)
	}
	res, err := t.h.run(ctx, "yara", argv, nil, clampTimeout(args.TimeoutSec, 120, 600))
	if err != nil {
		return "", fmt.Errorf("yara_scan: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("yara_scan: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	out := renderYara(parseYara(string(res.stdout)), clampCount(args.MaxMatches, 100, 500))
	if res.truncated {
		out += "...[yara output exceeded 16MB; later matches were not read]...\n"
	}
	return capRender(out), nil
}

func (t *yaraScanTool) argv(rules, path string, recursive, showStrings bool) ([]string, error) {
	if strings.TrimSpace(rules) == "" {
		return nil, fmt.Errorf("rules is required")
	}
	r, err := t.h.confine(rules, "")
	if err != nil {
		return nil, err
	}
	target, err := t.h.confine(path, ".")
	if err != nil {
		return nil, err
	}
	argv := []string{"-w", "-N"}
	if recursive {
		argv = append(argv, "-r")
	}
	if showStrings {
		argv = append(argv, "-s")
	}
	return append(argv, r, target), nil
}

// parseYara reads "RULE FILE" lines; with -s, "0xOFF:$id: data" lines follow their match.
func parseYara(out string) []yaraMatch {
	var ms []yaraMatch
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "0x") && len(ms) > 0 {
			last := &ms[len(ms)-1]
			if off, rest, ok := strings.Cut(line, ":"); ok {
				id, _, _ := strings.Cut(rest, ":")
				last.strs = append(last.strs, off+":"+id)
			}
			continue
		}
		rule, file, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		ms = append(ms, yaraMatch{rule: rule, file: file})
	}
	return ms
}

func renderYara(ms []yaraMatch, max int) string {
	rules, files := map[string]int{}, map[string]bool{}
	for _, m := range ms {
		rules[m.rule]++
		files[m.file] = true
	}
	var b strings.Builder
	fmt.Fprintf(&b, "yara_scan: %d matches, %d distinct rules, %d files\n", len(ms), len(rules), len(files))
	for i, m := range ms {
		if i == max {
			fmt.Fprintf(&b, "... %d more matches not listed\n", len(ms)-max)
			break
		}
		fmt.Fprintf(&b, "- %s -> %s", m.rule, m.file)
		if len(m.strs) > 0 {
			shown := m.strs
			if len(shown) > 5 {
				shown = shown[:5]
			}
			fmt.Fprintf(&b, " [%s", strings.Join(shown, ", "))
			if len(m.strs) > 5 {
				fmt.Fprintf(&b, ", +%d", len(m.strs)-5)
			}
			b.WriteString("]")
		}
		b.WriteString("\n")
	}
	return b.String()
}
