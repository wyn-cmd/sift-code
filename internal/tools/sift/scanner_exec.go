package sift

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"reasonix/internal/base/proc"
	"reasonix/internal/base/secrets"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrScannerMissing: the scanner binary is not on PATH.
	ErrScannerMissing = errors.New("scanner is not installed on PATH")
	// ErrScannerUnconfined: forbid-read roots are set but no OS sandbox could wrap the scanner.
	ErrScannerUnconfined = errors.New("scanner refused: forbid-read roots are configured and the OS sandbox is unavailable")
	// ErrScannerTimeout: the host deadline expired before the scanner exited.
	ErrScannerTimeout = errors.New("scanner timed out")
	// ErrPathOutsideWorkspace: a path argument resolves outside the workspace root.
	ErrPathOutsideWorkspace = errors.New("path resolves outside the workspace")
	// ErrScannerOutput: the scanner exited without output the tool could parse.
	ErrScannerOutput = errors.New("scanner produced no parsable output")
)

const (
	scannerMaxStdout = 16 << 20
	scannerMaxStderr = 64 << 10
	scannerMaxRender = 24 << 10
)

// scannerHost runs allowlisted scanner binaries without a shell, confined to the
// workspace and wrapped by the same OS sandbox spec as bash.
type scannerHost struct {
	root string
	sb   sandbox.Spec
	// eng & clock are optional: a host built without them has no engagement window.
	eng   EngagementEndpoint
	clock func() time.Time
	// limits is shared by every scanner built from one Register call; nil means no limit.
	limits *targetLimits
}

func (h scannerHost) ledger() *ledger {
	l := newLedger(h.root)
	l.eng = h.eng.get
	if h.clock != nil {
		l.now = h.clock
	}
	return l
}

func (h scannerHost) now() time.Time {
	if h.clock != nil {
		return h.clock()
	}
	return time.Now()
}

type scannerResult struct {
	stdout    []byte
	stderr    string
	exitCode  int
	truncated bool
}

func (h scannerHost) run(ctx context.Context, bin string, args, env []string, timeout time.Duration) (scannerResult, error) {
	return h.runUnder(ctx, h.sb, bin, args, env, timeout)
}

// runUnder runs bin under spec, a narrowed copy of the host's sandbox spec.
func (h scannerHost) runUnder(ctx context.Context, spec sandbox.Spec, bin string, args, env []string, timeout time.Duration) (scannerResult, error) {
	return h.runInput(ctx, spec, bin, args, env, nil, timeout)
}

// runInput is runUnder with stdin. A file the host writes under the temp dir
// is not a way in: the Linux sandbox gives each command a private /tmp.
func (h scannerHost) runInput(ctx context.Context, spec sandbox.Spec, bin string, args, env []string, stdin io.Reader, timeout time.Duration) (scannerResult, error) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return scannerResult{}, fmt.Errorf("%s: %w", bin, ErrScannerMissing)
	}
	prepared := sandbox.PrepareArgs(spec, append([]string{path}, args...), "")
	if len(spec.ForbidReadRoots) > 0 && !prepared.Wrapped {
		return scannerResult{}, fmt.Errorf("%s: %w", bin, ErrScannerUnconfined)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// codeql[go/command-injection] bin is an allowlisted or host-configured binary resolved via exec.LookPath; prepared.Argv[0] is either that binary or the OS sandbox wrapper, executed directly without a shell.
	cmd := exec.CommandContext(runCtx, prepared.Argv[0], prepared.Argv[1:]...)
	cmd.Dir = h.root
	cmd.Env = setEnv(secrets.ProcessEnv(), append(prepared.EnvOverrides, env...))
	proc.HideWindow(cmd)
	cmd.Stdin = stdin
	stdout := &capBuffer{max: scannerMaxStdout}
	stderr := &capBuffer{max: scannerMaxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := cmd.Run()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return scannerResult{}, fmt.Errorf("%s: %w after %s", bin, ErrScannerTimeout, timeout)
	}
	res := scannerResult{stdout: stdout.buf.Bytes(), stderr: strings.TrimSpace(stderr.buf.String()), truncated: stdout.cut}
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

// stateDir is a fresh directory a scanner may write its own settings & caches
// to, and the spec that makes it writable; HOME is read-only inside the sandbox.
func (h scannerHost) stateDir(prefix string) (string, sandbox.Spec, func(), error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", sandbox.Spec{}, nil, err
	}
	spec := h.sb
	spec.WriteRoots = append(append([]string(nil), h.sb.WriteRoots...), dir)
	return dir, spec, func() { _ = os.RemoveAll(dir) }, nil
}

// confine resolves p inside the workspace and returns an argv-safe relative
// path; it fails when p escapes the root or does not exist.
func (h scannerHost) confine(p, def string) (string, error) {
	if strings.TrimSpace(p) == "" {
		p = def
	}
	abs, ok := resolveConfinedPath(h.root, p)
	if !ok {
		return "", fmt.Errorf("%q: %w", p, ErrPathOutsideWorkspace)
	}
	if _, err := os.Stat(abs); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(h.root)
	if err != nil {
		return "", err
	}
	realTarget, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if _, ok := resolveConfinedPath(realRoot, realTarget); !ok {
		return "", fmt.Errorf("%q: %w", p, ErrPathOutsideWorkspace)
	}
	rel, err := filepath.Rel(h.root, abs)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return ".", nil
	}
	// A leading "./" keeps a file named like a flag from being parsed as one.
	return "." + string(filepath.Separator) + rel, nil
}

func clampTimeout(sec, def, max int) time.Duration {
	if sec <= 0 {
		sec = def
	}
	if sec > max {
		sec = max
	}
	return time.Duration(sec) * time.Second
}

func clampCount(n, def, max int) int {
	if n <= 0 {
		n = def
	}
	if n > max {
		n = max
	}
	return n
}

func setEnv(env, overrides []string) []string {
	for _, kv := range overrides {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			continue
		}
		out := env[:0]
		for _, item := range env {
			if k, _, _ := strings.Cut(item, "="); k != key {
				out = append(out, item)
			}
		}
		env = append(out, kv)
	}
	return env
}

// capRender bounds what reaches the model and says so when it cuts.
func capRender(s string) string {
	if len(s) <= scannerMaxRender {
		return s
	}
	return s[:scannerMaxRender] + "\n...[output truncated by host at 24KB]..."
}

// stderrTail is the last few lines of a scanner's stderr, for failure attribution.
func stderrTail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 8 {
		lines = lines[len(lines)-8:]
	}
	return strings.Join(lines, "\n")
}

type capBuffer struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room < len(p) {
		c.cut = true
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}
