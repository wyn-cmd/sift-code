package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/event"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/jobs"
)

func fakeInteractiveProgram(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake interactive program is a POSIX shell script")
	}
	dir := testenv.TempDir(t)
	script := `#!/bin/sh
trap 'printf "INTERRUPTED\nPROMPT> "' INT
printf 'PROMPT> '
while IFS= read -r line; do
  case "$line" in
    quit) printf 'bye\n'; exit 0 ;;
    color) printf '\033[31mRED\033[0m\n'; printf 'PROMPT> ' ;;
    *) printf 'got:%s\n' "$line"; printf 'PROMPT> ' ;;
  esac
done
`
	if err := os.WriteFile(filepath.Join(dir, "gdb"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func sessionTestContext(t *testing.T, root string) (context.Context, *interactiveSessionTool, *jobs.Manager) {
	t.Helper()
	jm := jobs.NewManager(event.Discard)
	t.Cleanup(jm.Close)
	ctx := jobs.WithSession(jobs.WithManager(context.Background(), jm), "session-test")
	return ctx, newInteractiveSessionTool(scannerHost{root: root}), jm
}

var sessionIDPattern = regexp.MustCompile(`session (session-\d+)`)

func readSessionUntil(t *testing.T, ctx context.Context, tl *interactiveSessionTool, id, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var all strings.Builder
	for time.Now().Before(deadline) {
		out, err := tl.Execute(ctx, json.RawMessage(`{"action":"read","session_id":"`+id+`","wait_ms":300}`))
		if err != nil {
			t.Fatal(err)
		}
		all.WriteString(out)
		if strings.Contains(all.String(), want) {
			return all.String()
		}
	}
	t.Fatalf("session output never contained %q:\n%s", want, all.String())
	return ""
}

func TestInteractiveSessionDrivesPTYProgram(t *testing.T) {
	fakeInteractiveProgram(t)
	root := testenv.TempDir(t)
	ctx, tl, _ := sessionTestContext(t, root)
	out, err := tl.Execute(ctx, json.RawMessage(`{"action":"start","program":"gdb","label":"fake debugger"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Started interactive session") || !strings.Contains(out, "session-") {
		t.Fatalf("start output:\n%s", out)
	}
	id := sessionIDPattern.FindStringSubmatch(out)[1]
	if got := readSessionUntil(t, ctx, tl, id, "PROMPT>"); !strings.Contains(got, "PROMPT>") {
		t.Fatalf("initial output:\n%s", got)
	}
	if _, err := tl.Execute(ctx, json.RawMessage(`{"action":"send","session_id":"`+id+`","text":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if got := readSessionUntil(t, ctx, tl, id, "got:hello"); !strings.Contains(got, "got:hello") {
		t.Fatalf("command output:\n%s", got)
	}
	if _, err := tl.Execute(ctx, json.RawMessage(`{"action":"send","session_id":"`+id+`","text":"color"}`)); err != nil {
		t.Fatal(err)
	}
	if got := readSessionUntil(t, ctx, tl, id, "RED"); strings.Contains(got, "\x1b[") {
		t.Fatalf("ANSI escape leaked into output:\n%q", got)
	}
	list, err := tl.Execute(ctx, json.RawMessage(`{"action":"list"}`))
	if err != nil || !strings.Contains(list, id) || !strings.Contains(list, "fake debugger") {
		t.Fatalf("list output = %q, %v", list, err)
	}
	if _, err := tl.Execute(ctx, json.RawMessage(`{"action":"close","session_id":"`+id+`"}`)); err != nil {
		t.Fatal(err)
	}
	list, err = tl.Execute(ctx, json.RawMessage(`{"action":"list"}`))
	if err != nil || !strings.Contains(list, "No interactive sessions") {
		t.Fatalf("list after close = %q, %v", list, err)
	}
}

func TestInteractiveSessionRefusesUnsafeInput(t *testing.T) {
	fakeInteractiveProgram(t)
	root := testenv.TempDir(t)
	ctx, tl, _ := sessionTestContext(t, root)
	bad := []string{
		`{"action":"start","program":"rm"}`,
		`{"action":"start","program":"../gdb"}`,
		`{"action":"start","program":"python3.99"}`,
		`{"action":"bogus"}`,
		`{"action":"start"}`,
	}
	for _, raw := range bad {
		if _, err := tl.Execute(ctx, json.RawMessage(raw)); err == nil {
			t.Errorf("%s: expected refusal", raw)
		}
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"action":"start","program":"gdb"}`)); err == nil {
		t.Fatal("session started without a job manager")
	}
}

func TestSessionProgramsAreAllowlistedAndResolveOnPath(t *testing.T) {
	programs := sessionPrograms()
	if len(programs) == 0 {
		t.Fatal("no interactive programs allowlisted")
	}
	for _, p := range programs {
		if strings.ContainsAny(p, `/\`) {
			t.Errorf("allowlist entry %q contains a path separator", p)
		}
	}
	if _, _, err := resolveSessionProgram("msfconsole-typo"); err == nil {
		t.Fatal("an unlisted program resolved")
	}
}

func TestInteractiveSessionRunsUnderSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PTY test")
	}
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{testenv.TempDir(t)}, Network: true}
	if !sandbox.AvailableFor(spec) {
		t.Skip("OS sandbox unavailable on this host")
	}
	root := testenv.TempDir(t)
	spec.WriteRoots = []string{root}
	outside := filepath.Join(testenv.TempDir(t), "escaped")
	binDir := testenv.TempDir(t)
	script := fmt.Sprintf("#!/bin/sh\nif touch %q 2>/dev/null; then echo WROTE; else echo BLOCKED; fi\nprintf 'PROMPT> '\n", outside)
	if err := os.WriteFile(filepath.Join(binDir, "gdb"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	jm := jobs.NewManager(event.Discard)
	t.Cleanup(jm.Close)
	ctx := jobs.WithSession(jobs.WithManager(context.Background(), jm), "sandbox-test")
	tl := newInteractiveSessionTool(scannerHost{root: root, sb: spec})
	out, err := tl.Execute(ctx, json.RawMessage(`{"action":"start","program":"gdb"}`))
	if err != nil {
		t.Fatal(err)
	}
	id := sessionIDPattern.FindStringSubmatch(out)[1]
	got := readSessionUntil(t, ctx, tl, id, "PROMPT>")
	if !strings.Contains(got, "BLOCKED") || strings.Contains(got, "WROTE") {
		t.Fatalf("sandbox did not block the write:\n%s", got)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("the session wrote outside its write roots")
	}
	if _, err := tl.Execute(ctx, json.RawMessage(`{"action":"close","session_id":"`+id+`"}`)); err != nil {
		t.Fatal(err)
	}
}
