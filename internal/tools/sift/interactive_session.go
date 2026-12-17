package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"reasonix/internal/base/proc"
	"reasonix/internal/base/secrets"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/jobs"
)

var (
	// ErrSessionRejected means the session request was malformed or not allowed.
	ErrSessionRejected = errors.New("interactive session refused")
	// ErrSessionUnsupported means this platform has no native PTY implementation.
	ErrSessionUnsupported = errors.New("interactive sessions require a POSIX PTY and are not supported on this platform")
	// ErrSessionMissing means the requested interactive program is not on PATH.
	ErrSessionMissing = errors.New("interactive program is not installed on PATH")
	// ErrSessionUnconfined means an enforcing sandbox could not wrap the session.
	ErrSessionUnconfined = errors.New("interactive session refused: the OS sandbox is unavailable on this host")
	// ErrSessionLimit means too many interactive sessions are already running.
	ErrSessionLimit = errors.New("too many interactive sessions are running")
)

const (
	sessionMaxRender    = 24 << 10
	sessionMaxSessions  = 4
	sessionMaxArgs      = 64
	sessionMaxArgBytes  = 4096
	sessionMaxSendBytes = 16 << 10
	sessionDefaultCols  = 120
	sessionDefaultRows  = 40
	sessionMaxWaitMS    = 10_000
)

// interactivePrograms is the allowlist of programs that may run in a PTY.
// The list is deliberate: bash & python already exist as one-shot tools, and
// an interactive terminal is what msfconsole, gdb, r2, nc & ssh require.
var interactivePrograms = map[string]string{
	"msfconsole":    "Metasploit console",
	"msfdb":         "Metasploit database manager",
	"gdb":           "GNU debugger",
	"gdb-multiarch": "multi-architecture GNU debugger",
	"lldb":          "LLDB debugger",
	"radare2":       "radare2",
	"r2":            "radare2",
	"rizin":         "rizin",
	"sqlmap":        "sqlmap console",
	"nc":            "netcat",
	"ncat":          "ncat",
	"netcat":        "netcat",
	"socat":         "socat",
	"ssh":           "OpenSSH client",
	"sftp":          "OpenSSH SFTP client",
	"ftp":           "FTP client",
	"telnet":        "telnet client",
	"smbclient":     "SMB client",
	"sqlite3":       "SQLite shell",
	"mysql":         "MySQL client",
	"psql":          "PostgreSQL client",
	"redis-cli":     "Redis client",
	"openssl":       "OpenSSL command",
	"python3":       "Python REPL",
	"python":        "Python REPL",
	"bash":          "bash",
	"sh":            "POSIX shell",
	"zsh":           "zsh",
	"fish":          "fish",
}

type interactiveSessionTool struct{ h scannerHost }

func newInteractiveSessionTool(h scannerHost) *interactiveSessionTool {
	return &interactiveSessionTool{h: h}
}

func (t *interactiveSessionTool) Name() string   { return "interactive_session" }
func (t *interactiveSessionTool) ReadOnly() bool { return false }
func (t *interactiveSessionTool) Description() string {
	return "Start and drive a real pseudo-terminal (PTY) session for interactive programs that need a TTY, such as Metasploit's msfconsole, gdb, radare2, netcat, ssh, sqlmap, python or an interactive shell. Actions: start, send, read, interrupt, close, list. A session is a session-scoped background job: it survives across turns, runs under the same OS sandbox spec as bash with a per-session writable HOME, and its output is stripped of ANSI control sequences when read. The program must be on PATH and in the fixed allowlist (msfconsole, msfdb, gdb, gdb-multiarch, lldb, radare2, r2, rizin, sqlmap, nc, ncat, netcat, socat, ssh, sftp, ftp, telnet, smbclient, sqlite3, mysql, psql, redis-cli, openssl, python3, python, bash, sh, zsh, fish). Use bash for one-shot commands. Shells and interpreters in the allowlist can run arbitrary commands; open them only when the user asks, and in ask mode allow the session or the tool for the session so steering does not prompt each call. Sending text, Ctrl-C or closing is your job; never type fabricated credentials or widen a target beyond what the user authorised."
}
func (t *interactiveSessionTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["start", "send", "read", "interrupt", "close", "list"], "description": "start a PTY session, send text, read new output, send Ctrl-C, close it, or list running sessions." },
    "program": { "type": "string", "description": "Allowlisted interactive program for action=start (basename only, no path separators)." },
    "args": { "type": "array", "items": { "type": "string" }, "description": "Arguments passed directly to program, no shell interpolation." },
    "label": { "type": "string", "description": "Optional short label shown to the user and in list." },
    "session_id": { "type": "string", "description": "Session id returned by start, for send/read/interrupt/close." },
    "text": { "type": "string", "description": "Input text for action=send." },
    "enter": { "type": "boolean", "description": "Append Enter (\\r) after text (default true)." },
    "wait_ms": { "type": "integer", "description": "For action=read: wait up to this many milliseconds for new output (default 0, max 10000)." },
    "cols": { "type": "integer", "description": "Terminal columns for action=start (default 120, range 20-300)." },
    "rows": { "type": "integer", "description": "Terminal rows for action=start (default 40, range 5-100)." }
  }
}`)
}

func (t *interactiveSessionTool) ApprovalPreview(args json.RawMessage) *tool.ApprovalPreview {
	var a sessionArgs
	if json.Unmarshal(args, &a) != nil || strings.ToLower(strings.TrimSpace(a.Action)) != "start" {
		return nil
	}
	cmdline := strings.TrimSpace(a.Program + " " + strings.Join(a.Args, " "))
	rows := []tool.ApprovalPreviewRow{{Label: "Program", Value: cmdline}, {Label: "Working dir", Value: t.h.root}}
	if strings.TrimSpace(a.Label) != "" {
		rows = append(rows, tool.ApprovalPreviewRow{Label: "Label", Value: a.Label})
	}
	return &tool.ApprovalPreview{
		Title:    "Start interactive session",
		Rows:     rows,
		HighRisk: []string{"Runs " + cmdline + " in a real pseudo-terminal under the workspace sandbox; a shell, interpreter, debugger or exploitation console can run arbitrary commands and open connections."},
	}
}

type sessionArgs struct {
	Action    string   `json:"action"`
	Program   string   `json:"program"`
	Args      []string `json:"args"`
	Label     string   `json:"label"`
	SessionID string   `json:"session_id"`
	Text      string   `json:"text"`
	Enter     *bool    `json:"enter"`
	WaitMS    int      `json:"wait_ms"`
	Cols      int      `json:"cols"`
	Rows      int      `json:"rows"`
}

func (t *interactiveSessionTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a sessionArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("interactive_session: invalid args: %w", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	switch action {
	case "start":
		return t.start(ctx, &a)
	case "send":
		return t.send(ctx, &a, false)
	case "interrupt":
		return t.send(ctx, &a, true)
	case "read":
		return t.read(ctx, &a)
	case "close":
		return t.close(ctx, &a)
	case "list":
		return t.list(ctx)
	default:
		return "", fmt.Errorf("%w: unknown action %q (want start, send, read, interrupt, close or list)", ErrSessionRejected, a.Action)
	}
}

func sessionJobKey(jm *jobs.Manager, session, id string) sessionKey {
	return sessionKey{manager: jm, session: session, id: strings.TrimSpace(id)}
}

func (t *interactiveSessionTool) start(ctx context.Context, a *sessionArgs) (string, error) {
	jm, ok := jobs.FromContext(ctx)
	if !ok || jm == nil {
		return "", fmt.Errorf("%w: interactive sessions need the session job manager", ErrSessionRejected)
	}
	base := strings.ToLower(strings.TrimSpace(a.Program))
	base, bin, err := resolveSessionProgram(base)
	if err != nil {
		return "", fmt.Errorf("interactive_session: %w", err)
	}
	if err := validateSessionArgs(a.Args); err != nil {
		return "", err
	}
	sessionID := jobs.SessionFromContext(ctx)
	if runningSessionCount(jm, sessionID) >= sessionMaxSessions {
		return "", fmt.Errorf("%w: at most %d at once; close one with action=close or kill_shell", ErrSessionLimit, sessionMaxSessions)
	}
	cols := clampRange(a.Cols, sessionDefaultCols, 20, 300)
	rows := clampRange(a.Rows, sessionDefaultRows, 5, 100)
	desc := oneLine(strings.TrimSpace(a.Label), 80)
	if desc == "" {
		desc = oneLine(base+" "+strings.Join(a.Args, " "), 120)
	}
	detail := base
	if len(a.Args) > 0 {
		detail += " " + strings.Join(a.Args, " ")
	}
	handle := &sessionHandle{started: make(chan error, 1)}
	job := jm.StartForSession(sessionID, "session", desc, func(jobCtx context.Context, out io.Writer) (string, error) {
		return t.runSession(jobCtx, out, handle, bin, base, a.Args, cols, rows)
	}, jobs.WithPresentation(desc, detail))
	var startErr error
	select {
	case startErr = <-handle.started:
	case <-time.After(15 * time.Second):
		startErr = fmt.Errorf("%w: session did not start within 15s", ErrSessionRejected)
	}
	if startErr != nil {
		jm.KillForSession(sessionID, job.ID)
		return "", fmt.Errorf("interactive_session: %w", startErr)
	}
	registerSession(sessionJobKey(jm, sessionID, job.ID), handle)
	return fmt.Sprintf("Started interactive session %s (%s) in a PTY (working dir %s). Read new output with action=read (session_id=%q) or bash_output(job_id=%q); send input with action=send; stop it with action=close or kill_shell(job_id=%q).", job.ID, detail, t.h.root, job.ID, job.ID, job.ID), nil
}

func validateSessionArgs(args []string) error {
	if len(args) > sessionMaxArgs {
		return fmt.Errorf("%w: at most %d arguments", ErrSessionRejected, sessionMaxArgs)
	}
	total := 0
	for _, arg := range args {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: an argument contains a NUL byte", ErrSessionRejected)
		}
		if len(arg) > sessionMaxArgBytes {
			return fmt.Errorf("%w: an argument is longer than %d bytes", ErrSessionRejected, sessionMaxArgBytes)
		}
		total += len(arg)
	}
	if total > sessionMaxArgBytes*sessionMaxSessions {
		return fmt.Errorf("%w: arguments are too long", ErrSessionRejected)
	}
	return nil
}

func clampRange(n, def, lo, hi int) int {
	if n <= 0 {
		return def
	}
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func runningSessionCount(jm *jobs.Manager, session string) int {
	n := 0
	for _, v := range jm.RunningForSession(session) {
		if v.Kind == "session" {
			n++
		}
	}
	return n
}

func (t *interactiveSessionTool) runSession(ctx context.Context, out io.Writer, handle *sessionHandle, bin, base string, args []string, cols, rows int) (string, error) {
	state, spec, cleanup, err := t.h.stateDir("sift-session-")
	if err != nil {
		handle.signalStart(err)
		return "", err
	}
	defer cleanup()
	prepared := sandbox.PrepareArgs(spec, append([]string{bin}, args...), "")
	if spec.Enforce() && !prepared.Wrapped {
		err := fmt.Errorf("%w: %s", ErrSessionUnconfined, sandbox.UnavailableMessageFor(spec))
		handle.signalStart(err)
		return "", err
	}
	// codeql[go/command-injection] bin is resolved from the fixed interactivePrograms allowlist via exec.LookPath; prepared.Argv[0] is either that binary or the OS sandbox wrapper, executed directly without a shell under ApprovalPreview and sandbox enforcement.
	cmd := exec.Command(prepared.Argv[0], prepared.Argv[1:]...)
	cmd.Dir = t.h.root
	env := append([]string(nil), prepared.EnvOverrides...)
	env = append(env,
		"HOME="+state,
		"XDG_CONFIG_HOME="+state,
		"XDG_DATA_HOME="+state,
		"XDG_CACHE_HOME="+state,
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
	)
	cmd.Env = setEnv(secrets.ProcessEnv(), env)
	proc.HideWindow(cmd)
	tty, err := startSessionTTY(cmd, cols, rows)
	if err != nil {
		handle.signalStart(err)
		return "", err
	}
	handle.attach(tty)
	handle.signalStart(nil)

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, rerr := tty.Read(buf)
			if n > 0 {
				_, _ = out.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var runErr error
	select {
	case runErr = <-waitCh:
	case <-ctx.Done():
		killSessionProcess(cmd)
		select {
		case runErr = <-waitCh:
		case <-time.After(5 * time.Second):
			_ = tty.Close()
		}
	}
	select {
	case <-readDone:
	case <-time.After(500 * time.Millisecond):
		_ = tty.Close()
		<-readDone
	}
	_ = tty.Close()
	handle.finish()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if runErr != nil {
		return "", runErr
	}
	return "", nil
}

func (t *interactiveSessionTool) send(ctx context.Context, a *sessionArgs, interrupt bool) (string, error) {
	jm, session := sessionManager(ctx)
	if jm == nil {
		return "", fmt.Errorf("%w: interactive sessions need the session job manager", ErrSessionRejected)
	}
	id := strings.TrimSpace(a.SessionID)
	if id == "" {
		return "", fmt.Errorf("%w: session_id is required", ErrSessionRejected)
	}
	handle := lookupSession(sessionJobKey(jm, session, id))
	if handle == nil {
		return "", fmt.Errorf("%w: session %q is not running", ErrSessionRejected, id)
	}
	if interrupt {
		if err := handle.write([]byte{0x03}); err != nil {
			return "", fmt.Errorf("%w: session %q: %v", ErrSessionRejected, id, err)
		}
		return fmt.Sprintf("Sent Ctrl-C to session %s.", id), nil
	}
	if len(a.Text) > sessionMaxSendBytes || strings.ContainsRune(a.Text, 0) {
		return "", fmt.Errorf("%w: text is too long or contains a NUL byte", ErrSessionRejected)
	}
	text := a.Text
	enter := true
	if a.Enter != nil {
		enter = *a.Enter
	}
	if enter && (text == "" || (text[len(text)-1] != '\n' && text[len(text)-1] != '\r')) {
		text += "\r"
	}
	if err := handle.write([]byte(text)); err != nil {
		return "", fmt.Errorf("%w: session %q: %v", ErrSessionRejected, id, err)
	}
	return fmt.Sprintf("Sent %d bytes to session %s.", len(text), id), nil
}

func (t *interactiveSessionTool) read(ctx context.Context, a *sessionArgs) (string, error) {
	jm, session := sessionManager(ctx)
	if jm == nil {
		return "", fmt.Errorf("%w: interactive sessions need the session job manager", ErrSessionRejected)
	}
	id := strings.TrimSpace(a.SessionID)
	if id == "" {
		return "", fmt.Errorf("%w: session_id is required", ErrSessionRejected)
	}
	wait := clampRange(a.WaitMS, 0, 0, sessionMaxWaitMS)
	var acc strings.Builder
	var status jobs.Status
	deadline := time.Now().Add(time.Duration(wait) * time.Millisecond)
	for {
		text, st, ok := jm.OutputForSession(session, id)
		if !ok {
			return "", fmt.Errorf("%w: session %q is unknown", ErrSessionRejected, id)
		}
		status = st
		if text != "" {
			acc.WriteString(text)
		}
		if acc.Len() > 0 || st != jobs.Running || wait <= 0 || !time.Now().Before(deadline) {
			break
		}
		remaining := time.Until(deadline)
		if remaining > 100*time.Millisecond {
			remaining = 100 * time.Millisecond
		}
		if remaining <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(remaining):
		}
	}
	output := cleanSessionOutput(acc.String())
	if output == "" {
		output = "(no new output)"
	}
	return fmt.Sprintf("session %s [%s]\n%s", id, status, clipSessionOutput(output)), nil
}

func (t *interactiveSessionTool) close(ctx context.Context, a *sessionArgs) (string, error) {
	jm, session := sessionManager(ctx)
	if jm == nil {
		return "", fmt.Errorf("%w: interactive sessions need the session job manager", ErrSessionRejected)
	}
	id := strings.TrimSpace(a.SessionID)
	if id == "" {
		return "", fmt.Errorf("%w: session_id is required", ErrSessionRejected)
	}
	handle := lookupSession(sessionJobKey(jm, session, id))
	if jm.KillForSession(session, id) {
		_, outcome := jm.WaitForSession(ctx, session, []string{id}, jobs.WaitOptions{Timeout: 5 * time.Second})
		if outcome == jobs.WaitTimedOut {
			return "", fmt.Errorf("%w: session %q did not stop within 5s", ErrSessionRejected, id)
		}
		return fmt.Sprintf("Closed interactive session %s.", id), nil
	}
	if handle != nil {
		handle.finish()
		return fmt.Sprintf("Session %s was already not running.", id), nil
	}
	if _, ok := jm.PeekForSession(session, id, 1); ok {
		return fmt.Sprintf("Session %s was already not running.", id), nil
	}
	return "", fmt.Errorf("%w: session %q is unknown", ErrSessionRejected, id)
}

func (t *interactiveSessionTool) list(ctx context.Context) (string, error) {
	jm, session := sessionManager(ctx)
	if jm == nil {
		return "", fmt.Errorf("%w: interactive sessions need the session job manager", ErrSessionRejected)
	}
	var lines []string
	for _, v := range jm.RunningForSession(session) {
		if v.Kind != "session" {
			continue
		}
		label := v.Description
		if strings.TrimSpace(label) == "" {
			label = v.Label
		}
		lines = append(lines, fmt.Sprintf("- %s  %s  %s", v.ID, label, v.Status))
	}
	if len(lines) == 0 {
		return "No interactive sessions are running.", nil
	}
	slices.Sort(lines)
	return fmt.Sprintf("Running interactive sessions (%d):\n%s", len(lines), strings.Join(lines, "\n")), nil
}

func sessionManager(ctx context.Context) (*jobs.Manager, string) {
	jm, ok := jobs.FromContext(ctx)
	if !ok || jm == nil {
		return nil, ""
	}
	return jm, jobs.SessionFromContext(ctx)
}

func cleanSessionOutput(s string) string {
	s = ansi.Strip(strings.ToValidUTF8(s, ""))
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.TrimRight(s, "\n")
}

func clipSessionOutput(s string) string {
	if len(s) <= sessionMaxRender {
		return s
	}
	cut := len(s) - sessionMaxRender
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return "[earlier output truncated]\n" + s[cut:]
}

type sessionTTY interface {
	io.Reader
	io.Writer
	Close() error
}

type sessionKey struct {
	manager *jobs.Manager
	session string
	id      string
}

type sessionHandle struct {
	mu        sync.Mutex
	tty       sessionTTY
	exited    bool
	key       sessionKey
	started   chan error
	startOnce sync.Once
}

func (h *sessionHandle) signalStart(err error) {
	h.startOnce.Do(func() { h.started <- err })
}

func (h *sessionHandle) attach(tty sessionTTY) {
	h.mu.Lock()
	h.tty = tty
	h.mu.Unlock()
}

func (h *sessionHandle) write(p []byte) error {
	h.mu.Lock()
	tty, exited := h.tty, h.exited
	h.mu.Unlock()
	if exited || tty == nil {
		return ErrSessionRejected
	}
	_, err := tty.Write(p)
	return err
}

func (h *sessionHandle) finish() {
	h.mu.Lock()
	h.exited = true
	key := h.key
	h.key = sessionKey{}
	h.mu.Unlock()
	if key.manager != nil {
		sessionRegistry.Lock()
		if sessionRegistry.m[key] == h {
			delete(sessionRegistry.m, key)
		}
		sessionRegistry.Unlock()
	}
}

var sessionRegistry = struct {
	sync.Mutex
	m map[sessionKey]*sessionHandle
}{m: map[sessionKey]*sessionHandle{}}

func registerSession(key sessionKey, h *sessionHandle) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exited {
		return
	}
	h.key = key
	sessionRegistry.Lock()
	sessionRegistry.m[key] = h
	sessionRegistry.Unlock()
}

func lookupSession(key sessionKey) *sessionHandle {
	sessionRegistry.Lock()
	defer sessionRegistry.Unlock()
	return sessionRegistry.m[key]
}

// resolveSessionProgram is exposed for doctor/tests: it reports the allowlisted program name & path.
func resolveSessionProgram(program string) (base, path string, err error) {
	base = strings.ToLower(strings.TrimSpace(program))
	if base == "" || strings.ContainsAny(base, `/\`) {
		return "", "", fmt.Errorf("%w: program must be a bare allowlisted program name", ErrSessionRejected)
	}
	if _, ok := interactivePrograms[base]; !ok {
		return base, "", fmt.Errorf("%w: %q is not in the interactive program allowlist", ErrSessionRejected, base)
	}
	path, err = exec.LookPath(base)
	if err != nil {
		return base, "", fmt.Errorf("%w: %s", ErrSessionMissing, base)
	}
	return base, path, nil
}

// sessionPrograms lists the allowlisted interactive programs in deterministic order.
func sessionPrograms() []string {
	out := make([]string, 0, len(interactivePrograms))
	for name := range interactivePrograms {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
