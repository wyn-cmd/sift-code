package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrGhidraMissing means Ghidra's analyzeHeadless was not found.
	ErrGhidraMissing = errors.New("Ghidra analyzeHeadless not found: set GHIDRA_INSTALL_DIR or put analyzeHeadless on PATH")
	// ErrGhidraRejected means the Ghidra request was invalid or the script refused the target.
	ErrGhidraRejected = errors.New("Ghidra request refused")
	// ErrGhidraOutput means Ghidra produced no parsable result file.
	ErrGhidraOutput = errors.New("Ghidra produced no parsable output")
)

type ghidraFunction struct {
	Name              string `json:"name"`
	Address           string `json:"address"`
	Size              int64  `json:"size"`
	CallingConvention string `json:"calling_convention"`
	Signature         string `json:"signature"`
}

type ghidraXref struct {
	FromAddress  string `json:"from_address"`
	FromFunction string `json:"from_function"`
	ToAddress    string `json:"to_address"`
	RefType      string `json:"ref_type"`
}

type ghidraPayload struct {
	Error         string           `json:"error"`
	ProgramName   string           `json:"program_name"`
	Language      string           `json:"language"`
	ImageBase     string           `json:"image_base"`
	FunctionCount int              `json:"function_count"`
	Functions     []ghidraFunction `json:"functions"`
	Imports       []string         `json:"imports"`
	Exports       []string         `json:"exports"`
	FunctionName  string           `json:"function_name"`
	Address       string           `json:"address"`
	ReturnType    string           `json:"return_type"`
	Signature     string           `json:"signature"`
	Source        string           `json:"source"`
	Xrefs         []ghidraXref     `json:"xrefs"`
}

type GhidraEndpoint struct {
	// Getenv reads the configured environment for GHIDRA_INSTALL_DIR.
	Getenv func(string) string
	// CacheDir is where analysed Ghidra projects persist between calls; empty disables caching.
	CacheDir string
}

type ghidraInspectTool struct {
	h        scannerHost
	getenv   func(string) string
	cacheDir string
}

func newGhidraInspectTool(h scannerHost, ep GhidraEndpoint) *ghidraInspectTool {
	getenv := ep.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	return &ghidraInspectTool{h: h, getenv: getenv, cacheDir: ep.CacheDir}
}

func (t *ghidraInspectTool) Name() string   { return "ghidra_inspect" }
func (t *ghidraInspectTool) ReadOnly() bool { return true }
func (t *ghidraInspectTool) Description() string {
	return "Headless Ghidra static reverse engineering of one workspace binary: import & auto-analyse it offline in a temporary project, then return program metadata, function list & signatures, decompiled C for a function, or cross-references to a function/address. Action overview (default) or functions returns the program header, function count, imports, exports & function signatures with optional substring filter; decompile needs function (name or address) & returns Ghidra's decompiler output; xrefs needs target (name or address) & returns incoming references. Needs Ghidra installed: GHIDRA_INSTALL_DIR/support/analyzeHeadless or analyzeHeadless on PATH. Read-only & offline under the OS sandbox; analysed projects are cached by binary digest so later actions on the same binary reuse the import & analysis (Ghidra startup still dominates each call). Use binary_triage first for fast triage; use radare2/objdump/gdb for quick disassembly."
}
func (t *ghidraInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative binary file to analyse (regular file)." },
    "action": { "type": "string", "enum": ["overview", "functions", "decompile", "xrefs"], "description": "overview (default), functions, decompile or xrefs." },
    "function": { "type": "string", "description": "Function name or address for action=decompile (also accepted for xrefs)." },
    "target": { "type": "string", "description": "Address or function name for action=xrefs." },
    "filter": { "type": "string", "description": "Case-insensitive substring filter on function name/signature for action=functions." },
    "max_items": { "type": "integer", "description": "Items to render (default 60, max 500)." },
    "timeout_sec": { "type": "integer", "description": "Ghidra headless timeout in seconds (default 300, max 900)." }
  }
}`)
}

func (t *ghidraInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path       string `json:"path"`
		Action     string `json:"action"`
		Function   string `json:"function"`
		Target     string `json:"target"`
		Filter     string `json:"filter"`
		MaxItems   int    `json:"max_items"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("ghidra_inspect: invalid args: %w", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "overview"
	}
	if action != "overview" && action != "functions" && action != "decompile" && action != "xrefs" {
		return "", fmt.Errorf("ghidra_inspect: %w: unknown action %q (want overview, functions, decompile or xrefs)", ErrGhidraRejected, a.Action)
	}
	target := strings.TrimSpace(a.Target)
	if action == "decompile" {
		target = strings.TrimSpace(a.Function)
		if target == "" {
			return "", fmt.Errorf("ghidra_inspect: %w: action=decompile needs function", ErrGhidraRejected)
		}
	}
	if action == "xrefs" && target == "" {
		target = strings.TrimSpace(a.Function)
		if target == "" {
			return "", fmt.Errorf("ghidra_inspect: %w: action=xrefs needs target or function", ErrGhidraRejected)
		}
	}
	if err := validateGhidraArg("target", target); err != nil {
		return "", err
	}
	if len(a.Filter) > 256 || strings.ContainsAny(a.Filter, "\x00\r\n") {
		return "", fmt.Errorf("ghidra_inspect: %w: filter is too long or contains control characters", ErrGhidraRejected)
	}
	rel, err := t.h.confine(a.Path, "")
	if err != nil {
		return "", fmt.Errorf("ghidra_inspect: %w", err)
	}
	if strings.TrimSpace(a.Path) == "" || rel == "." {
		return "", fmt.Errorf("ghidra_inspect: %w: path must name a regular file", ErrGhidraRejected)
	}
	abs := filepath.Join(t.h.root, rel)
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("ghidra_inspect: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fmt.Errorf("ghidra_inspect: %w: path %q is not a non-empty regular file", ErrGhidraRejected, a.Path)
	}
	headless, err := ResolveGhidraHeadless(t.getenv)
	if err != nil {
		return "", fmt.Errorf("ghidra_inspect: %w", err)
	}
	maxItems := clampCount(a.MaxItems, 60, 500)
	timeout := clampTimeout(a.TimeoutSec, 300, 900)
	payload, err := t.run(ctx, headless, abs, rel, action, target, timeout)
	if err != nil {
		return "", fmt.Errorf("ghidra_inspect: %w", err)
	}
	return capRender(renderGhidra(rel, action, target, payload, maxItems, a.Filter)), nil
}

func validateGhidraArg(name, value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") || strings.HasPrefix(value, "-") {
		return fmt.Errorf("ghidra_inspect: %w: %s is too long, starts with '-', or contains control characters", ErrGhidraRejected, name)
	}
	return nil
}

func (t *ghidraInspectTool) run(ctx context.Context, headless, binary, rel, action, target string, timeout time.Duration) (ghidraPayload, error) {
	state, spec, cleanup, err := t.h.stateDir("sift-ghidra-")
	if err != nil {
		return ghidraPayload{}, err
	}
	defer cleanup()
	spec.Network, spec.Egress = false, nil
	scriptPath := filepath.Join(state, "sift_ghidra.py")
	if err := os.WriteFile(scriptPath, []byte(ghidraPostScript), 0o600); err != nil {
		return ghidraPayload{}, fmt.Errorf("writing helper script: %w", err)
	}
	outPath := filepath.Join(state, "out.json")
	cache := openGhidraProjectCache(t.cacheDir, binary, headless)
	if cache != nil {
		defer cache.close()
		spec.WriteRoots = append(spec.WriteRoots, cache.root)
	}
	runOnce := func(projectDir string, reuse bool, program string, deleteProject bool) (ghidraPayload, error) {
		args := []string{projectDir, "sift"}
		if reuse {
			args = append(args, "-process", program, "-noanalysis")
		} else {
			args = append(args, "-import", binary)
		}
		args = append(args, "-postScript", scriptPath, action)
		if target != "" {
			args = append(args, target)
		}
		if deleteProject {
			args = append(args, "-deleteProject")
		}
		env := []string{
			"HOME=" + state,
			"XDG_CONFIG_HOME=" + state,
			"XDG_CACHE_HOME=" + state,
			"XDG_DATA_HOME=" + state,
			"TMPDIR=" + state,
			"SIFT_GHIDRA_OUT=" + outPath,
		}
		res, err := t.h.runUnder(ctx, spec, headless, args, env, timeout)
		if err != nil {
			return ghidraPayload{}, err
		}
		raw, rerr := os.ReadFile(outPath)
		if rerr != nil {
			detail := stderrTail(res.stderr)
			if detail == "" {
				detail = "no stderr"
			}
			return ghidraPayload{}, fmt.Errorf("%w: exit %d, %s", ErrGhidraOutput, res.exitCode, detail)
		}
		var payload ghidraPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			return ghidraPayload{}, fmt.Errorf("%w: %w", ErrGhidraOutput, err)
		}
		if strings.TrimSpace(payload.Error) != "" {
			return ghidraPayload{}, fmt.Errorf("%w: %s", ErrGhidraRejected, payload.Error)
		}
		return payload, nil
	}
	if cache == nil {
		projectDir := filepath.Join(state, "project")
		if err := os.MkdirAll(projectDir, 0o700); err != nil {
			return ghidraPayload{}, fmt.Errorf("creating project dir: %w", err)
		}
		return runOnce(projectDir, false, "", true)
	}
	payload, err := runOnce(cache.root, cache.reuse, cache.program, false)
	if err != nil && cache.reuse && errors.Is(err, ErrGhidraOutput) {
		cache.reset()
		payload, err = runOnce(cache.root, false, "", false)
	}
	if err != nil {
		if errors.Is(err, ErrGhidraOutput) {
			cache.reset()
		}
		return ghidraPayload{}, err
	}
	cache.record(payload.ProgramName)
	pruneGhidraCache(t.cacheDir, cache.key)
	return payload, nil
}

// ResolveGhidraHeadless locates Ghidra's analyzeHeadless script: GHIDRA_INSTALL_DIR
// first, then analyzeHeadless on PATH.
func ResolveGhidraHeadless(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if dir := strings.TrimSpace(getenv("GHIDRA_INSTALL_DIR")); dir != "" {
		for _, name := range []string{"analyzeHeadless", "analyzeHeadless.bat"} {
			for _, sub := range []string{"support", ""} {
				p := filepath.Join(dir, sub, name)
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					if abs, err := filepath.Abs(p); err == nil {
						return abs, nil
					}
					return p, nil
				}
			}
		}
	}
	for _, name := range []string{"analyzeHeadless", "analyzeHeadless.bat"} {
		if p, err := exec.LookPath(name); err == nil {
			if abs, err := filepath.Abs(p); err == nil {
				return abs, nil
			}
			return p, nil
		}
	}
	return "", ErrGhidraMissing
}

func renderGhidra(rel, action, target string, p ghidraPayload, maxItems int, filter string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ghidra_inspect: %s (action=%s)\n", rel, action)
	switch action {
	case "decompile":
		fmt.Fprintf(&b, "function: %s @ %s\n", p.FunctionName, p.Address)
		if p.ReturnType != "" {
			fmt.Fprintf(&b, "return type: %s\n", p.ReturnType)
		}
		if p.Signature != "" {
			fmt.Fprintf(&b, "signature: %s\n", p.Signature)
		}
		b.WriteString("source:\n")
		b.WriteString(strings.TrimSpace(p.Source))
		b.WriteString("\n")
	case "xrefs":
		name := ""
		if p.FunctionName != "" {
			name = " (" + p.FunctionName + ")"
		}
		fmt.Fprintf(&b, "target: %s%s\n", p.Address, name)
		fmt.Fprintf(&b, "xrefs: %d\n", len(p.Xrefs))
		for i, x := range p.Xrefs {
			if i == maxItems {
				fmt.Fprintf(&b, "  ... %d more\n", len(p.Xrefs)-maxItems)
				break
			}
			from := x.FromFunction
			if from == "" {
				from = "?"
			}
			fmt.Fprintf(&b, "  %s [%s] -> %s  (%s)\n", x.FromAddress, from, x.ToAddress, x.RefType)
		}
	default:
		fmt.Fprintf(&b, "program: %s\nlanguage: %s\nimage base: %s\n", p.ProgramName, p.Language, p.ImageBase)
		fmt.Fprintf(&b, "functions: %d total", p.FunctionCount)
		if len(p.Functions) < p.FunctionCount {
			fmt.Fprintf(&b, " (%d captured by the headless script)", len(p.Functions))
		}
		b.WriteString("\n")
		if len(p.Imports) > 0 {
			fmt.Fprintf(&b, "imports (%d): %s\n", len(p.Imports), strings.Join(capList(p.Imports, 40), ", "))
		}
		if len(p.Exports) > 0 {
			fmt.Fprintf(&b, "exports (%d): %s\n", len(p.Exports), strings.Join(capList(p.Exports, 40), ", "))
		}
		shown := 0
		matched := 0
		var lines []string
		for _, f := range p.Functions {
			if filter != "" && !strings.Contains(strings.ToLower(f.Name+" "+f.Signature), strings.ToLower(filter)) {
				continue
			}
			matched++
			if shown >= maxItems {
				continue
			}
			shown++
			sig := oneLine(f.Signature, 200)
			if sig == "" {
				sig = f.Name
			}
			lines = append(lines, fmt.Sprintf("  0x%s  %s  (%d bytes)", strings.TrimPrefix(f.Address, "0x"), sig, f.Size))
		}
		if filter != "" {
			fmt.Fprintf(&b, "functions matching %q: %d\n", filter, matched)
		} else if action == "functions" {
			fmt.Fprintf(&b, "functions listed: %d of %d\n", shown, matched)
		}
		if shown < matched {
			lines = append(lines, fmt.Sprintf("  ... %d more", matched-shown))
		}
		for _, line := range lines {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}
