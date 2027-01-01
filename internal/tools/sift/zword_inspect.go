package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrZwordMissing means the zword CLI binary was not found.
	ErrZwordMissing = errors.New("zword CLI not found: set ZWORD_BIN or put zword on PATH")
	// ErrZwordRejected means the zword request arguments were invalid or refused.
	ErrZwordRejected = errors.New("zword request refused")
	// ErrZwordOutput means zword exited with an error or produced unusable output.
	ErrZwordOutput = errors.New("zword produced no usable output")
)

const zwordMaxInputBytes = 128 << 20

// ZwordEndpoint configures how zword_inspect locates the zword CLI binary and
// persists its read-only analysis store between calls.
type ZwordEndpoint struct {
	// Getenv reads the configured environment for ZWORD_BIN.
	Getenv func(string) string
	// CacheDir is where zword's analysis store persists between calls; empty uses a temp store per call.
	CacheDir string
}

type zwordInspectTool struct {
	h        scannerHost
	getenv   func(string) string
	cacheDir string
}

func newZwordInspectTool(h scannerHost, ep ZwordEndpoint) *zwordInspectTool {
	getenv := ep.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	return &zwordInspectTool{h: h, getenv: getenv, cacheDir: ep.CacheDir}
}

func (t *zwordInspectTool) Name() string   { return "zword_inspect" }
func (t *zwordInspectTool) ReadOnly() bool { return true }
func (t *zwordInspectTool) Description() string {
	return "Fast, offline, read-only reverse engineering of a workspace binary via the zword CLI (Rust, no JVM, no target execution). Actions: overview (inspect headers/segments), find_function, function_at, decompile (typed C pseudocode with provenance), callers, callees, xrefs, caller_args (values passed for arg N at direct call sites), find_string (strings & referencing functions), search_bytes (hex/wildcard pattern), diff (compare path vs path_b), and emulate (runs one function in zword's lifted IR emulator, never the host CPU). Needs zword installed: ZWORD_BIN or zword on PATH. Runs read-only & offline under the OS sandbox with a persistent store cache when available. Use binary_triage first for fast mitigation/string/packer triage; use ghidra_inspect as the fallback when zword is missing or deeper multi-pass analysis is needed."
}

func (t *zwordInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative binary file to analyse (regular file)." },
    "path_b": { "type": "string", "description": "Second workspace-relative binary file for action=diff." },
    "action": {
      "type": "string",
      "enum": ["overview", "find_function", "function_at", "decompile", "callers", "callees", "xrefs", "caller_args", "find_string", "search_bytes", "diff", "emulate"],
      "description": "Analysis action (default overview)."
    },
    "target": { "type": "string", "description": "Function name or 0x address for find_function, function_at, decompile, callers, callees, xrefs, caller_args, emulate; query text for find_string; hex pattern for search_bytes." },
    "function": { "type": "string", "description": "Alias for target." },
    "contains": { "type": "boolean", "description": "Substring match for action=find_function." },
    "arg_index": { "type": "integer", "description": "1-based argument index for action=caller_args (default 1)." },
    "emulate_args": { "type": "array", "items": { "type": "string" }, "description": "Arguments for action=emulate (at most 16: integers, str:TEXT, wstr:TEXT, hex:BYTES, buf:N)." },
    "max_instructions": { "type": "integer", "description": "Instruction budget for action=emulate (default 100000, max 5000000)." },
    "detail": { "type": "string", "enum": ["brief", "full"], "description": "Output verbosity passed to zword (default brief)." },
    "budget_ms": { "type": "integer", "description": "Index preparation budget in milliseconds (default 30000, max 120000)." },
    "timeout_sec": { "type": "integer", "description": "Subprocess timeout in seconds (default 120, max 600)." }
  }
}`)
}

var zwordActions = map[string]bool{
	"overview":      true,
	"find_function": true,
	"function_at":   true,
	"decompile":     true,
	"callers":       true,
	"callees":       true,
	"xrefs":         true,
	"caller_args":   true,
	"find_string":   true,
	"search_bytes":  true,
	"diff":          true,
	"emulate":       true,
}

func (t *zwordInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path            string   `json:"path"`
		PathB           string   `json:"path_b"`
		Action          string   `json:"action"`
		Target          string   `json:"target"`
		Function        string   `json:"function"`
		Contains        bool     `json:"contains"`
		ArgIndex        int      `json:"arg_index"`
		EmulateArgs     []string `json:"emulate_args"`
		MaxInstructions int      `json:"max_instructions"`
		Detail          string   `json:"detail"`
		BudgetMs        int      `json:"budget_ms"`
		TimeoutSec      int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("zword_inspect: invalid args: %w", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "overview"
	}
	if !zwordActions[action] {
		return "", fmt.Errorf("zword_inspect: %w: unknown action %q", ErrZwordRejected, a.Action)
	}
	target := strings.TrimSpace(a.Target)
	if target == "" {
		target = strings.TrimSpace(a.Function)
	}
	if action != "overview" && action != "diff" && target == "" {
		return "", fmt.Errorf("zword_inspect: %w: action=%s needs target", ErrZwordRejected, action)
	}
	if err := validateZwordArg("target", target, action == "find_string"); err != nil {
		return "", err
	}
	detail := strings.ToLower(strings.TrimSpace(a.Detail))
	if detail == "" {
		detail = "brief"
	}
	if detail != "brief" && detail != "full" {
		return "", fmt.Errorf("zword_inspect: %w: detail must be brief or full", ErrZwordRejected)
	}
	if len(a.EmulateArgs) > 16 {
		return "", fmt.Errorf("zword_inspect: %w: emulate_args allows at most 16 items", ErrZwordRejected)
	}
	for _, ea := range a.EmulateArgs {
		if len(ea) > 256 || strings.ContainsAny(ea, "\x00\r\n") {
			return "", fmt.Errorf("zword_inspect: %w: invalid emulate arg", ErrZwordRejected)
		}
	}

	abs, rel, err := t.confineRegularFile(a.Path)
	if err != nil {
		return "", err
	}
	var absB, relB string
	if action == "diff" {
		if strings.TrimSpace(a.PathB) == "" {
			return "", fmt.Errorf("zword_inspect: %w: action=diff needs path_b", ErrZwordRejected)
		}
		absB, relB, err = t.confineRegularFile(a.PathB)
		if err != nil {
			return "", err
		}
	}

	bin, err := ResolveZword(t.getenv)
	if err != nil {
		return "", fmt.Errorf("zword_inspect: %w", err)
	}

	budgetMs := clampCount(a.BudgetMs, 30000, 120000)
	timeout := clampTimeout(a.TimeoutSec, 120, 600)
	argIndex := a.ArgIndex
	if argIndex <= 0 {
		argIndex = 1
	}
	maxInsns := a.MaxInstructions
	if maxInsns <= 0 {
		maxInsns = 100000
	}
	if maxInsns > 5000000 {
		maxInsns = 5000000
	}

	args, isText := buildZwordArgs(action, abs, absB, target, a.Contains, argIndex, a.EmulateArgs, maxInsns, detail, budgetMs)
	out, err := t.run(ctx, bin, args, timeout)
	if err != nil {
		return "", fmt.Errorf("zword_inspect: %w", err)
	}
	return capRender(renderZword(rel, relB, action, target, out, isText)), nil
}

func (t *zwordInspectTool) confineRegularFile(p string) (abs, rel string, err error) {
	rel, err = t.h.confine(p, "")
	if err != nil {
		return "", "", fmt.Errorf("zword_inspect: %w", err)
	}
	if strings.TrimSpace(p) == "" || rel == "." {
		return "", "", fmt.Errorf("zword_inspect: %w: path must name a regular file", ErrZwordRejected)
	}
	abs = filepath.Join(t.h.root, rel)
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", fmt.Errorf("zword_inspect: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", "", fmt.Errorf("zword_inspect: %w: path %q is not a non-empty regular file", ErrZwordRejected, p)
	}
	if info.Size() > zwordMaxInputBytes {
		return "", "", fmt.Errorf("zword_inspect: %w: path %q exceeds %d bytes", ErrZwordRejected, p, zwordMaxInputBytes)
	}
	return abs, rel, nil
}

func validateZwordArg(name, value string, allowDash bool) error {
	if value == "" {
		return nil
	}
	if len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("zword_inspect: %w: %s is too long or contains control characters", ErrZwordRejected, name)
	}
	if !allowDash && strings.HasPrefix(value, "-") {
		return fmt.Errorf("zword_inspect: %w: %s must not start with '-'", ErrZwordRejected, name)
	}
	return nil
}

func buildZwordArgs(action, abs, absB, target string, contains bool, argIndex int, emulateArgs []string, maxInsns int, detail string, budgetMs int) ([]string, bool) {
	maxBytesStr := strconv.Itoa(zwordMaxInputBytes)
	budgetStr := strconv.Itoa(budgetMs)
	switch action {
	case "overview":
		return []string{"inspect", abs}, false
	case "find_function":
		args := []string{"find-function", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail}
		if contains {
			args = append(args, "--contains")
		}
		return append(args, "--", abs, target), false
	case "function_at":
		return []string{"function-at", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "decompile":
		return []string{"decompile", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--text", "--", abs, target}, true
	case "callers":
		return []string{"callers", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "callees":
		return []string{"callees", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "xrefs":
		return []string{"xrefs", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "caller_args":
		return []string{"caller-args", "--arg", strconv.Itoa(argIndex), "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "find_string":
		return []string{"find-string", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "search_bytes":
		return []string{"search-bytes", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, target}, false
	case "diff":
		return []string{"diff", "--budget-ms", budgetStr, "--max-input-bytes", maxBytesStr, "--detail", detail, "--", abs, absB}, false
	case "emulate":
		args := []string{
			"emulate",
			"--budget-ms", budgetStr,
			"--max-input-bytes", maxBytesStr,
			"--detail", detail,
			"--max-instructions", strconv.Itoa(maxInsns),
		}
		for _, ea := range emulateArgs {
			args = append(args, "--arg="+ea)
		}
		return append(args, "--", abs, target), false
	default:
		return []string{"inspect", abs}, false
	}
}

func (t *zwordInspectTool) run(ctx context.Context, bin string, baseArgs []string, timeout time.Duration) (string, error) {
	state, spec, cleanup, err := t.h.stateDir("sift-zword-")
	if err != nil {
		return "", err
	}
	defer cleanup()
	spec.Network, spec.Egress = false, nil

	storeDir := filepath.Join(state, "store")
	useCache := false
	if cache := strings.TrimSpace(t.cacheDir); cache != "" {
		if err := os.MkdirAll(cache, 0o700); err == nil {
			storeDir = cache
			spec.WriteRoots = append(spec.WriteRoots, storeDir)
			useCache = true
		}
	}
	if !useCache {
		if err := os.MkdirAll(storeDir, 0o700); err != nil {
			return "", fmt.Errorf("creating store dir: %w", err)
		}
	}

	args := make([]string, 0, len(baseArgs)+2)
	if len(baseArgs) > 0 && baseArgs[0] != "inspect" {
		// Insert --store before "--" separator so flags are parsed cleanly.
		inserted := false
		for i, tok := range baseArgs {
			if tok == "--" {
				args = append(args, "--store", storeDir)
				args = append(args, baseArgs[i:]...)
				inserted = true
				break
			}
			args = append(args, tok)
		}
		if !inserted {
			args = append(args, "--store", storeDir)
		}
	} else {
		args = append(args, baseArgs...)
	}

	env := []string{
		"HOME=" + state,
		"XDG_CONFIG_HOME=" + state,
		"XDG_CACHE_HOME=" + state,
		"XDG_DATA_HOME=" + state,
		"TMPDIR=" + state,
	}
	res, err := t.h.runUnder(ctx, spec, bin, args, env, timeout)
	if err != nil {
		return "", err
	}
	out := strings.TrimSpace(string(res.stdout))
	if res.exitCode != 0 {
		detail := stderrTail(res.stderr)
		if detail == "" {
			detail = oneLine(out, 300)
		}
		if detail == "" {
			detail = "no stderr"
		}
		return "", fmt.Errorf("%w: exit %d, %s", ErrZwordOutput, res.exitCode, detail)
	}
	if out == "" {
		detail := stderrTail(res.stderr)
		if detail == "" {
			detail = "empty stdout"
		}
		return "", fmt.Errorf("%w: %s", ErrZwordOutput, detail)
	}
	return out, nil
}

// ResolveZword locates the zword CLI binary: ZWORD_BIN first, then zword on PATH.
func ResolveZword(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if explicit := strings.TrimSpace(getenv("ZWORD_BIN")); explicit != "" {
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			if abs, err := filepath.Abs(explicit); err == nil {
				return abs, nil
			}
			return explicit, nil
		}
	}
	for _, name := range []string{"zword", "zword.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			if abs, err := filepath.Abs(p); err == nil {
				return abs, nil
			}
			return p, nil
		}
	}
	return "", ErrZwordMissing
}

func renderZword(rel, relB, action, target, out string, isText bool) string {
	var b strings.Builder
	if action == "diff" {
		fmt.Fprintf(&b, "zword_inspect: %s vs %s (action=diff)\n", rel, relB)
	} else {
		fmt.Fprintf(&b, "zword_inspect: %s (action=%s", rel, action)
		if target != "" {
			fmt.Fprintf(&b, ", target=%q", target)
		}
		b.WriteString(")\n")
	}
	if isText {
		b.WriteString("source:\n")
		b.WriteString(out)
		b.WriteString("\n")
		return b.String()
	}
	var pretty map[string]any
	if json.Unmarshal([]byte(out), &pretty) == nil {
		if status, ok := pretty["status"].(string); ok && status == "preparing" {
			b.WriteString("note: zword returned status=preparing; retry with a larger budget_ms.\n")
		}
		if formatted, err := json.MarshalIndent(pretty, "", "  "); err == nil {
			b.Write(formatted)
			b.WriteString("\n")
			return b.String()
		}
	}
	b.WriteString(out)
	b.WriteString("\n")
	return b.String()
}
