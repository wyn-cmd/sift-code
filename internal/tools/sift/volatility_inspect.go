package sift

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/base/proc"
)

//go:embed volatility.Containerfile
var volatilityRecipe []byte

var (
	// ErrVolatilityNoRuntime means neither podman nor docker (or the configured runtime) is on PATH.
	ErrVolatilityNoRuntime = errors.New("no container runtime found, install podman or docker or set [sift.volatility] runtime")
	// ErrVolatilityConfig means [sift.volatility] holds an invalid setting.
	ErrVolatilityConfig = errors.New("invalid [sift.volatility] setting")
	// ErrVolatilityImageMissing means the configured Volatility 3 container image is not present locally.
	ErrVolatilityImageMissing = errors.New("volatility container image is not present locally, run sift-code volatility pull")
	// ErrVolatilityPluginRejected means the requested plugin or option is not in the read-only allow-list.
	ErrVolatilityPluginRejected = errors.New("volatility plugin or option is not allowed")
	// ErrVolatilityImageFile means the memory image path is not a readable regular file inside the workspace.
	ErrVolatilityImageFile = errors.New("memory image must be a regular file inside the workspace")
	// ErrVolatilityTimeout means the container execution exceeded its deadline.
	ErrVolatilityTimeout = errors.New("volatility analysis timed out")
	// ErrVolatilityOutput means Volatility exited without parsable JSON output.
	ErrVolatilityOutput = errors.New("volatility produced no parsable JSON output")
)

const (
	// VolatilityDefaultImage is used when [sift.volatility] image is unset; pull builds it from volatilityRecipe.
	VolatilityDefaultImage = "localhost/sift-code-volatility3:2.28.2"
	volatilityLabelKey     = "io.sift-code.managed"
	volatilityLabelValue   = "volatility"
	volatilityNamePrefix   = "sift-code-vol-"
	volatilityDefaultRows  = 200
	volatilityMaxRows      = 1000
	volatilityDefaultSecs  = 120
	volatilityMaxSecs      = 600
	volatilityMaxDepth     = 32
)

var (
	volatilityCPUsRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	volatilityKeyRe  = regexp.MustCompile(`^[A-Za-z0-9_\\.\-\s/]+$`)
)

// VolatilityEndpoint holds the user-only [sift.volatility] runtime and resource limits.
type VolatilityEndpoint struct {
	Runtime    string
	Image      string
	Memory     string
	CPUs       string
	SymbolsDir string
}

// VolatilityStatus reports the local container runtime, image presence, and resource bounds.
type VolatilityStatus struct {
	Runtime      string
	Image        string
	ImagePresent bool
	Memory       string
	CPUs         string
	SymbolsDir   string
	SymbolsFound bool
	Err          error
}

type volatilityPluginSpec struct {
	allowsPID bool
	allowsKey bool
}

// volatilityAllowlist enumerates read-only Volatility 3 triage plugins.
// Credential-dumping plugins (hashdump, cachedump, lsadump) and file-writing
// dump flags are deliberately excluded.
var volatilityAllowlist = map[string]volatilityPluginSpec{
	"banners.Banners":           {},
	"isfinfo.IsfInfo":           {},
	"windows.info":              {},
	"windows.pslist":            {allowsPID: true},
	"windows.pstree":            {allowsPID: true},
	"windows.psscan":            {allowsPID: true},
	"windows.cmdline":           {allowsPID: true},
	"windows.netscan":           {},
	"windows.netstat":           {},
	"windows.dlllist":           {allowsPID: true},
	"windows.malfind":           {allowsPID: true},
	"windows.handles":           {allowsPID: true},
	"windows.filescan":          {},
	"windows.envars":            {allowsPID: true},
	"windows.svcscan":           {},
	"windows.modules":           {},
	"windows.modscan":           {},
	"windows.ssdt":              {},
	"windows.ldrmodules":        {allowsPID: true},
	"windows.getsids":           {allowsPID: true},
	"windows.privileges":        {allowsPID: true},
	"windows.registry.hivelist": {},
	"windows.registry.printkey": {allowsKey: true},
	"windows.scheduled_tasks":   {},
	"linux.pslist":              {allowsPID: true},
	"linux.pstree":              {allowsPID: true},
	"linux.psscan":              {allowsPID: true},
	"linux.bash":                {allowsPID: true},
	"linux.sockstat":            {allowsPID: true},
	"linux.lsof":                {allowsPID: true},
	"linux.lsmod":               {},
	"linux.elfs":                {allowsPID: true},
	"linux.envars":              {allowsPID: true},
	"linux.mountinfo":           {allowsPID: true},
	"linux.proc":                {allowsPID: true},
	"linux.check_syscall":       {},
	"linux.check_modules":       {},
	"linux.hidden_modules":      {},
	"linux.malfind":             {allowsPID: true},
	"mac.pslist":                {allowsPID: true},
	"mac.pstree":                {allowsPID: true},
	"mac.bash":                  {allowsPID: true},
	"mac.netstat":               {},
	"mac.lsof":                  {allowsPID: true},
	"mac.lsmod":                 {},
	"mac.mount":                 {},
	"mac.malfind":               {allowsPID: true},
	"mac.check_syscall":         {},
}

type volatilityHost struct {
	root     string
	ep       VolatilityEndpoint
	lookPath func(string) (string, error)
	run      func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error)
	inspect  func(ctx context.Context, bin string, args ...string) (string, error)
	nextName func() string
}

func newVolatilityHost(root string, ep VolatilityEndpoint) *volatilityHost {
	return &volatilityHost{
		root:     root,
		ep:       ep,
		lookPath: exec.LookPath,
		run:      runVolatilityContainer,
		inspect:  runContainerCLI,
		nextName: newVolatilityContainerName,
	}
}

func newVolatilityContainerName() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return volatilityNamePrefix + hex.EncodeToString(b[:])
}

func (h *volatilityHost) normalized() VolatilityEndpoint {
	ep := h.ep
	ep.Runtime = strings.TrimSpace(ep.Runtime)
	ep.Image = strings.TrimSpace(ep.Image)
	if ep.Image == "" {
		ep.Image = VolatilityDefaultImage
	}
	ep.Memory = strings.TrimSpace(ep.Memory)
	if ep.Memory == "" {
		ep.Memory = "4g"
	}
	ep.CPUs = strings.TrimSpace(ep.CPUs)
	if ep.CPUs == "" {
		ep.CPUs = "2"
	}
	ep.SymbolsDir = strings.TrimSpace(ep.SymbolsDir)
	return ep
}

func (h *volatilityHost) validate() (VolatilityEndpoint, error) {
	ep := h.normalized()
	switch ep.Runtime {
	case "", "podman", "docker":
	default:
		return ep, fmt.Errorf("%w: runtime %q (use podman or docker)", ErrVolatilityConfig, ep.Runtime)
	}
	if strings.HasPrefix(ep.Image, "-") || strings.ContainsAny(ep.Image, " \t\r\n") {
		return ep, fmt.Errorf("%w: image %q", ErrVolatilityConfig, ep.Image)
	}
	if !batfishMemory.MatchString(ep.Memory) {
		return ep, fmt.Errorf("%w: memory %q (use a size such as 4g)", ErrVolatilityConfig, ep.Memory)
	}
	if !volatilityCPUsRe.MatchString(ep.CPUs) {
		return ep, fmt.Errorf("%w: cpus %q (use a number such as 2 or 1.5)", ErrVolatilityConfig, ep.CPUs)
	}
	if n, err := strconv.ParseFloat(ep.CPUs, 64); err != nil || n < 0.25 || n > 64 {
		return ep, fmt.Errorf("%w: cpus %q (must be between 0.25 and 64)", ErrVolatilityConfig, ep.CPUs)
	}
	if ep.SymbolsDir != "" {
		if strings.ContainsAny(ep.SymbolsDir, ",\r\n") {
			return ep, fmt.Errorf("%w: symbols_dir %q cannot contain commas or newlines", ErrVolatilityConfig, ep.SymbolsDir)
		}
		info, err := os.Stat(ep.SymbolsDir)
		if err != nil || !info.IsDir() {
			return ep, fmt.Errorf("%w: symbols_dir %q is not an existing directory", ErrVolatilityConfig, ep.SymbolsDir)
		}
	}
	return ep, nil
}

func (h *volatilityHost) runtime(ep VolatilityEndpoint) (name, path string, err error) {
	candidates := []string{"podman", "docker"}
	if ep.Runtime != "" {
		candidates = []string{ep.Runtime}
	}
	for _, c := range candidates {
		if p, lookErr := h.lookPath(c); lookErr == nil {
			return c, p, nil
		}
	}
	return "", "", ErrVolatilityNoRuntime
}

func (h *volatilityHost) resolveImageFile(rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("%w: image path is required", ErrVolatilityImageFile)
	}
	abs, ok := resolveConfinedPath(h.root, rel)
	if !ok {
		return "", fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	rootReal, err := filepath.EvalSymlinks(h.root)
	if err != nil {
		rootReal = h.root
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%q: %w", rel, ErrVolatilityImageFile)
	}
	if _, ok := resolveConfinedPath(rootReal, realPath); !ok {
		return "", fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	if strings.ContainsAny(realPath, ",\r\n") {
		return "", fmt.Errorf("%q: %w (path cannot contain commas or newlines)", rel, ErrVolatilityImageFile)
	}
	info, err := os.Stat(realPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fmt.Errorf("%q: %w", rel, ErrVolatilityImageFile)
	}
	return realPath, nil
}

func validateVolatilityPlugin(plugin string, pid int, key string) (string, []string, error) {
	p := strings.TrimSpace(plugin)
	spec, ok := volatilityAllowlist[p]
	if !ok {
		return "", nil, fmt.Errorf("%w: %q is not in the read-only plugin allow-list", ErrVolatilityPluginRejected, p)
	}
	var extra []string
	if pid < 0 {
		return "", nil, fmt.Errorf("%w: pid must be positive", ErrVolatilityPluginRejected)
	}
	if pid > 0 {
		if !spec.allowsPID {
			return "", nil, fmt.Errorf("%w: plugin %s does not accept pid", ErrVolatilityPluginRejected, p)
		}
		extra = append(extra, "--pid", strconv.Itoa(pid))
	}
	if strings.TrimSpace(key) != "" {
		k := strings.TrimSpace(key)
		if !spec.allowsKey {
			return "", nil, fmt.Errorf("%w: plugin %s does not accept key", ErrVolatilityPluginRejected, p)
		}
		if strings.HasPrefix(k, "-") || !volatilityKeyRe.MatchString(k) {
			return "", nil, fmt.Errorf("%w: registry key %q contains disallowed characters", ErrVolatilityPluginRejected, k)
		}
		extra = append(extra, "--key", k)
	}
	return p, extra, nil
}

// runArgs builds a hardened, networkless, read-only container invocation that
// mounts only the vetted memory image (and optional local symbols directory).
func (h *volatilityHost) runArgs(ep VolatilityEndpoint, containerName, imageFile, plugin string, pluginArgs []string) []string {
	args := []string{
		"run", "--rm", "--pull", "never",
		"--name", containerName,
		"--network", "none",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"-e", "HOME=/tmp",
		"-e", "XDG_CACHE_HOME=/tmp/.cache",
		"--memory", ep.Memory,
		"--cpus", ep.CPUs,
		"--pids-limit", "256",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		// SELinux denies an unlabelled bind mount, & relabelling would rewrite the evidence's xattrs.
		"--security-opt", "label=disable",
		"--label", volatilityLabelKey + "=" + volatilityLabelValue,
		"--mount", "type=bind,src=" + imageFile + ",dst=/evidence/image,readonly",
	}
	if ep.SymbolsDir != "" {
		args = append(args, "--mount", "type=bind,src="+ep.SymbolsDir+",dst=/symbols,readonly")
	}
	args = append(args, ep.Image, "--offline", "-r", "json", "-f", "/evidence/image")
	if ep.SymbolsDir != "" {
		args = append(args, "-s", "/symbols")
	}
	args = append(args, plugin)
	args = append(args, pluginArgs...)
	return args
}

func (h *volatilityHost) managed(ctx context.Context, bin string) ([]string, error) {
	out, err := h.inspect(ctx, bin, "ps", "--all", "--quiet", "--filter", "label="+volatilityLabelKey+"="+volatilityLabelValue)
	if err != nil {
		return nil, fmt.Errorf("listing volatility containers: %w", err)
	}
	return strings.Fields(out), nil
}

// StopVolatility removes any stray containers carrying sift-code's Volatility label.
func StopVolatility(ctx context.Context, ep VolatilityEndpoint) (int, error) {
	h := newVolatilityHost(".", ep)
	valid, err := h.validate()
	if err != nil {
		return 0, err
	}
	_, bin, err := h.runtime(valid)
	if err != nil {
		return 0, err
	}
	ids, err := h.managed(ctx, bin)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	if _, err := h.inspect(ctx, bin, append([]string{"rm", "-f"}, ids...)...); err != nil {
		return 0, fmt.Errorf("removing volatility containers: %w", err)
	}
	return len(ids), nil
}

func (h *volatilityHost) imagePresent(ctx context.Context, bin, image string) bool {
	_, err := h.inspect(ctx, bin, "image", "inspect", image)
	return err == nil
}

// ProbeVolatility reports the runtime, local image state, and resource limits without pulling or running anything.
func ProbeVolatility(ctx context.Context, ep VolatilityEndpoint) VolatilityStatus {
	h := newVolatilityHost(".", ep)
	norm := h.normalized()
	st := VolatilityStatus{
		Image:      norm.Image,
		Memory:     norm.Memory,
		CPUs:       norm.CPUs,
		SymbolsDir: norm.SymbolsDir,
	}
	if norm.SymbolsDir != "" {
		if info, err := os.Stat(norm.SymbolsDir); err == nil && info.IsDir() {
			st.SymbolsFound = true
		}
	}
	valid, err := h.validate()
	if err != nil {
		st.Err = err
		return st
	}
	name, path, err := h.runtime(valid)
	if err != nil {
		st.Err = err
		return st
	}
	st.Runtime = name
	st.ImagePresent = h.imagePresent(ctx, path, valid.Image)
	return st
}

// PullVolatility makes the configured image present on user command & returns its
// reference: the default is built from the embedded pinned recipe, any other pulled.
func PullVolatility(ctx context.Context, ep VolatilityEndpoint, stdout, stderr io.Writer) (string, error) {
	h := newVolatilityHost(".", ep)
	valid, err := h.validate()
	if err != nil {
		return "", err
	}
	_, path, err := h.runtime(valid)
	if err != nil {
		return "", err
	}
	args := []string{"pull", valid.Image}
	if valid.Image == VolatilityDefaultImage {
		dir, err := os.MkdirTemp("", "sift-volatility-build-")
		if err != nil {
			return valid.Image, err
		}
		defer os.RemoveAll(dir)
		recipe := filepath.Join(dir, "Containerfile")
		if err := os.WriteFile(recipe, volatilityRecipe, 0o644); err != nil {
			return valid.Image, err
		}
		args = []string{"build", "-t", valid.Image, "-f", recipe, dir}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	proc.HideWindow(cmd)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return valid.Image, err
	}
	return valid.Image, nil
}

func runVolatilityContainer(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	proc.HideWindow(cmd)
	stdout := &capBuffer{max: scannerMaxStdout}
	stderr := &capBuffer{max: scannerMaxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := cmd.Run()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return scannerResult{}, fmt.Errorf("%s: %w after %s", bin, ErrVolatilityTimeout, timeout)
	}
	res := scannerResult{
		stdout:    stdout.buf.Bytes(),
		stderr:    strings.TrimSpace(stderr.buf.String()),
		truncated: stdout.cut,
	}
	var exitErr *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.exitCode = exitErr.ExitCode()
	default:
		return scannerResult{}, fmt.Errorf("%s: %w", bin, runErr)
	}
	return res, nil
}

// parseVolatilityJSON parses Volatility 3 -r json output, flattening __children
// trees cleanly and preserving column order.
func parseVolatilityJSON(out []byte) ([]string, [][]string, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil, ErrVolatilityOutput
	}
	var roots []json.RawMessage
	if err := json.Unmarshal(trimmed, &roots); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrVolatilityOutput, err)
	}
	var cols []string
	index := map[string]int{}
	var rows [][]string
	hasChildren := false

	addCol := func(key string) int {
		if i, ok := index[key]; ok {
			return i
		}
		i := len(cols)
		index[key] = i
		cols = append(cols, key)
		return i
	}

	var walk func(raw json.RawMessage, depth int) error
	walk = func(raw json.RawMessage, depth int) error {
		if depth > volatilityMaxDepth {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return fmt.Errorf("%w: row is not an object", ErrVolatilityOutput)
		}
		row := make([]string, len(cols))
		var children []json.RawMessage
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrVolatilityOutput, err)
			}
			key, _ := tok.(string)
			if key == "__children" {
				var ch []json.RawMessage
				if err := dec.Decode(&ch); err == nil && len(ch) > 0 {
					hasChildren = true
					children = ch
				}
				continue
			}
			var v any
			if err := dec.Decode(&v); err != nil {
				return fmt.Errorf("%w: %w", ErrVolatilityOutput, err)
			}
			i := addCol(key)
			for len(row) <= i {
				row = append(row, "")
			}
			switch v.(type) {
			case nil:
			case map[string]any, []any:
				nested, _ := json.Marshal(v)
				row[i] = string(nested)
			default:
				row[i] = fmt.Sprint(v)
			}
		}
		if depth > 0 {
			i := addCol("depth")
			for len(row) <= i {
				row = append(row, "")
			}
			row[i] = strconv.Itoa(depth)
		}
		rows = append(rows, row)
		for _, child := range children {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	for _, item := range roots {
		if err := walk(item, 0); err != nil {
			return nil, nil, err
		}
	}
	if hasChildren {
		if di, ok := index["depth"]; ok {
			for i := range rows {
				for len(rows[i]) <= di {
					rows[i] = append(rows[i], "")
				}
				if rows[i][di] == "" {
					rows[i][di] = "0"
				}
			}
		}
	}
	return cols, rows, nil
}

func volatilityAllowlistNames() []string {
	names := make([]string, 0, len(volatilityAllowlist))
	for k := range volatilityAllowlist {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

type volatilityInspectTool struct {
	host *volatilityHost
}

func newVolatilityInspectTool(root string, ep VolatilityEndpoint) *volatilityInspectTool {
	return &volatilityInspectTool{host: newVolatilityHost(root, ep)}
}

func (t *volatilityInspectTool) Name() string { return "volatility_inspect" }

func (t *volatilityInspectTool) ReadOnly() bool { return true }

func (t *volatilityInspectTool) Description() string {
	return "Read-only memory forensics with Volatility 3 inside an isolated, networkless container (read-only image mount, CPU/memory limits, offline mode, and an allow-list of triage plugins). Never modifies the image or fetches remote symbols."
}

func (t *volatilityInspectTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"image": map[string]any{
				"type":        "string",
				"description": "Workspace-relative path to the memory image file (.raw, .mem, .dmp, .vmem, .lime, .elf).",
			},
			"plugin": map[string]any{
				"type":        "string",
				"enum":        volatilityAllowlistNames(),
				"description": "Allow-listed read-only Volatility 3 plugin name (for example windows.pslist, windows.netscan, linux.bash, mac.pslist, banners.Banners).",
			},
			"pid": map[string]any{
				"type":        "integer",
				"description": "Optional process ID filter for process-scoped plugins (such as pslist, cmdline, dlllist, malfind, handles, lsof).",
			},
			"key": map[string]any{
				"type":        "string",
				"description": "Optional registry key path for windows.registry.printkey.",
			},
			"filter": map[string]any{
				"type":        "string",
				"description": "Optional case-insensitive substring filter applied to parsed rows before max_rows truncation.",
			},
			"max_rows": map[string]any{
				"type":        "integer",
				"description": "Maximum rows to return (default 200, max 1000).",
			},
			"timeout_seconds": map[string]any{
				"type":        "integer",
				"description": "Container timeout in seconds (default 120, max 600).",
			},
		},
		"required": []string{"image", "plugin"},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

func (t *volatilityInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var in struct {
		Image          string `json:"image"`
		Plugin         string `json:"plugin"`
		PID            int    `json:"pid"`
		Key            string `json:"key"`
		Filter         string `json:"filter"`
		MaxRows        int    `json:"max_rows"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("volatility_inspect: invalid args: %w", err)
	}
	maxRows := clampCount(in.MaxRows, volatilityDefaultRows, volatilityMaxRows)
	timeout := clampTimeout(in.TimeoutSeconds, volatilityDefaultSecs, volatilityMaxSecs)

	ep, err := t.host.validate()
	if err != nil {
		return "", fmt.Errorf("volatility_inspect: %w", err)
	}
	plugin, pluginArgs, err := validateVolatilityPlugin(in.Plugin, in.PID, in.Key)
	if err != nil {
		return "", fmt.Errorf("volatility_inspect: %w", err)
	}
	imageFile, err := t.host.resolveImageFile(in.Image)
	if err != nil {
		return "", fmt.Errorf("volatility_inspect: %w", err)
	}
	_, bin, err := t.host.runtime(ep)
	if err != nil {
		return "", fmt.Errorf("volatility_inspect: %w", err)
	}
	if !t.host.imagePresent(ctx, bin, ep.Image) {
		return "", fmt.Errorf("volatility_inspect: %w (%s)", ErrVolatilityImageMissing, ep.Image)
	}

	name := t.host.nextName()
	args := t.host.runArgs(ep, name, imageFile, plugin, pluginArgs)
	res, err := t.host.run(ctx, bin, args, timeout)
	if err != nil {
		if errors.Is(err, ErrVolatilityTimeout) || ctx.Err() != nil {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = t.host.inspect(cleanCtx, bin, "rm", "-f", name)
		}
		return "", fmt.Errorf("volatility_inspect: %w", err)
	}
	cols, rows, parseErr := parseVolatilityJSON(res.stdout)
	if parseErr != nil || (res.exitCode != 0 && len(rows) == 0 && res.stderr != "") {
		cause := parseErr
		if cause == nil {
			cause = ErrVolatilityOutput
		}
		if res.stderr != "" {
			hint := ""
			lower := strings.ToLower(res.stderr)
			if strings.Contains(lower, "unsatisfied requirement") || strings.Contains(lower, "symbol") {
				hint = " (offline mode never downloads ISF symbols, so set [sift.volatility] symbols_dir to a local symbol folder if needed)"
			}
			return "", fmt.Errorf("volatility_inspect: %s failed (exit %d): %w (%s)%s", plugin, res.exitCode, cause, stderrTail(res.stderr), hint)
		}
		return "", fmt.Errorf("volatility_inspect: %w", cause)
	}

	totalBeforeFilter := len(rows)
	filter := strings.TrimSpace(in.Filter)
	if filter != "" {
		rows = filterVolatilityRows(rows, filter)
	}

	label := fmt.Sprintf("volatility %s (%s)", plugin, filepath.Base(in.Image))
	if filter != "" {
		label = fmt.Sprintf("volatility %s (%s, filter=%q matched %d/%d)", plugin, filepath.Base(in.Image), filter, len(rows), totalBeforeFilter)
	}
	rendered := renderRows(label, cols, rows, maxRows)
	if res.truncated {
		rendered += "\n(stdout reached 16 MiB cap, narrow with pid, filter, or a more specific plugin)\n"
	}
	return capRender(rendered), nil
}

func filterVolatilityRows(rows [][]string, needle string) [][]string {
	low := strings.ToLower(needle)
	var out [][]string
	for _, row := range rows {
		for _, cell := range row {
			if strings.Contains(strings.ToLower(cell), low) {
				out = append(out, row)
				break
			}
		}
	}
	return out
}
