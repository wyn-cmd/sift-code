package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrYaraEngine: the requested engine is unknown, or no engine is installed.
	ErrYaraEngine = errors.New("no usable YARA engine")
	// ErrScanTargetTooLarge: the target holds more files than one scan lists.
	ErrScanTargetTooLarge = errors.New("scan target holds too many files")
)

const yaraMaxListed = 50000

type yaraScanTool struct{ h scannerHost }

func newYaraScanTool(h scannerHost) *yaraScanTool { return &yaraScanTool{h: h} }

func (t *yaraScanTool) Name() string { return "yara_scan" }
func (t *yaraScanTool) Description() string {
	return "Match YARA rules (a workspace .yar/.yara file) against a workspace file or directory with the yara CLI (4.x) or YARA-X (yr); no shell, symlinks not followed. Returns rule -> file matches, optionally with matched string offsets. Use during incident triage on samples, dumps or artifacts; never executes them."
}
func (t *yaraScanTool) ReadOnly() bool { return true }
func (t *yaraScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["rules"],
  "properties": {
    "rules": { "type": "string", "description": "Workspace-relative YARA rules file." },
    "path": { "type": "string", "description": "Workspace-relative file or directory to scan (default: workspace root)." },
    "engine": { "type": "string", "enum": ["auto", "yara", "yara-x"], "description": "auto (default) uses yara when installed, else YARA-X (yr)." },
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

type yaraRequest struct {
	rules, target          string
	recursive, showStrings bool
}

func (t *yaraScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Rules       string `json:"rules"`
		Path        string `json:"path"`
		Engine      string `json:"engine"`
		Recursive   *bool  `json:"recursive"`
		ShowStrings bool   `json:"show_strings"`
		MaxMatches  int    `json:"max_matches"`
		TimeoutSec  int    `json:"timeout_sec"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("yara_scan: invalid args: %w", err)
	}
	engine, err := yaraEngine(args.Engine)
	if err != nil {
		return "", fmt.Errorf("yara_scan: %w", err)
	}
	req, err := t.request(args.Rules, args.Path, args.Recursive == nil || *args.Recursive, args.ShowStrings)
	if err != nil {
		return "", fmt.Errorf("yara_scan: %w", err)
	}
	timeout := clampTimeout(args.TimeoutSec, 120, 600)
	var ms []yaraMatch
	var res scannerResult
	if engine == "yara" {
		res, err = t.h.run(ctx, "yara", yaraArgv(req), nil, timeout)
		if err == nil && res.exitCode == 0 {
			ms = parseYara(string(res.stdout))
		}
	} else {
		var listed int
		ms, res, listed, err = t.runYaraX(ctx, req, timeout)
		if err == nil && listed == 0 {
			return fmt.Sprintf("yara_scan (yara-x): no regular files under %s to scan (symlinks are skipped)\n", req.target), nil
		}
	}
	if err != nil {
		return "", fmt.Errorf("yara_scan: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("yara_scan: %w (%s exit %d): %s", ErrScannerOutput, engine, res.exitCode, stderrTail(res.stderr))
	}
	out := fmt.Sprintf("yara_scan (%s): ", engine) + renderYara(ms, clampCount(args.MaxMatches, 100, 500))
	if res.truncated {
		out += "...[scanner output exceeded 16MB; later matches were not read]...\n"
	}
	if res.stderr != "" {
		out += "scanner reported:\n" + stderrTail(res.stderr) + "\n"
	}
	return capRender(out), nil
}

// yaraEngine resolves engine to "yara" or "yara-x"; auto prefers the 4.x CLI
// because its -N refuses symlinks inside the scanner itself.
func yaraEngine(engine string) (string, error) {
	switch engine {
	case "yara", "yara-x":
		return engine, nil
	case "", "auto":
		if _, err := exec.LookPath("yara"); err == nil {
			return "yara", nil
		}
		if _, err := exec.LookPath("yr"); err == nil {
			return "yara-x", nil
		}
		return "", fmt.Errorf("%w: neither yara nor yr is on PATH: %w", ErrYaraEngine, ErrScannerMissing)
	}
	return "", fmt.Errorf("%w: engine %q (want auto, yara or yara-x)", ErrYaraEngine, engine)
}

func (t *yaraScanTool) request(rules, path string, recursive, showStrings bool) (yaraRequest, error) {
	if strings.TrimSpace(rules) == "" {
		return yaraRequest{}, fmt.Errorf("rules is required")
	}
	r, err := t.h.confine(rules, "")
	if err != nil {
		return yaraRequest{}, err
	}
	// Both engines read "ns:file" as a namespace prefix, so a colon would split the path.
	if strings.Contains(r, ":") {
		return yaraRequest{}, fmt.Errorf("rules path %q contains ':', which YARA reads as a namespace separator", rules)
	}
	target, err := t.h.confine(path, ".")
	if err != nil {
		return yaraRequest{}, err
	}
	return yaraRequest{rules: r, target: target, recursive: recursive, showStrings: showStrings}, nil
}

func yaraArgv(req yaraRequest) []string {
	argv := []string{"-w", "-N"}
	if req.recursive {
		argv = append(argv, "-r")
	}
	if req.showStrings {
		argv = append(argv, "-s")
	}
	return append(argv, req.rules, req.target)
}

// runYaraX scans a host-built list of regular files: yr follows symlinks and
// has no flag to refuse them, so the walk, not the scanner, decides what is read.
func (t *yaraScanTool) runYaraX(ctx context.Context, req yaraRequest, timeout time.Duration) ([]yaraMatch, scannerResult, int, error) {
	files, err := yaraScanList(t.h.root, req.target, req.recursive)
	if err != nil || len(files) == 0 {
		return nil, scannerResult{}, 0, err
	}
	argv := []string{"scan", "-w", "--output-format", "ndjson"}
	if req.showStrings {
		argv = append(argv, "--print-strings=1")
	}
	argv = append(argv, "--scan-list", req.rules, "-")
	list := strings.NewReader(strings.Join(files, "\n") + "\n")
	res, err := t.h.runInput(ctx, t.h.sb, "yr", argv, nil, list, timeout)
	if err != nil || res.exitCode != 0 {
		return nil, res, len(files), err
	}
	ms, err := parseYaraX(string(res.stdout))
	return ms, res, len(files), err
}

// yaraScanList lists the regular files under target (workspace-relative,
// "./"-prefixed), never descending through or listing a symlink.
func yaraScanList(root, target string, recursive bool) ([]string, error) {
	abs := filepath.Join(root, target)
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%q is a symlink; give the path it points to", target)
	case !info.IsDir():
		return []string{target}, nil
	}
	var files []string
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != abs && !recursive {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(files) == yaraMaxListed {
			return fmt.Errorf("%w: more than %d under %s; narrow path", ErrScanTargetTooLarge, yaraMaxListed, target)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, "."+string(filepath.Separator)+rel)
		return nil
	})
	return files, err
}

// parseYaraX reads yr's ndjson: one object per scanned file that matched.
func parseYaraX(out string) ([]yaraMatch, error) {
	var ms []yaraMatch
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), scannerMaxStdout)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec struct {
			Path  string `json:"path"`
			Rules []struct {
				Identifier string `json:"identifier"`
				Strings    []struct {
					Identifier string `json:"identifier"`
					Offset     int64  `json:"offset"`
				} `json:"strings"`
			} `json:"rules"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return ms, fmt.Errorf("%w: %w", ErrScannerOutput, err)
		}
		for _, r := range rec.Rules {
			m := yaraMatch{rule: r.Identifier, file: rec.Path}
			for _, s := range r.Strings {
				m.strs = append(m.strs, fmt.Sprintf("0x%x:%s", s.Offset, s.Identifier))
			}
			ms = append(ms, m)
		}
	}
	return ms, sc.Err()
}

// parseYara reads "RULE FILE" lines; with -s, "0xOFF:$id: data" lines follow their match.
func parseYara(out string) []yaraMatch {
	var ms []yaraMatch
	for line := range strings.SplitSeq(out, "\n") {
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
	fmt.Fprintf(&b, "%d matches, %d distinct rules, %d files\n", len(ms), len(rules), len(files))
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
