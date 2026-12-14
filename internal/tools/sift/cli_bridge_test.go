package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/sandbox"
)

func TestCLIBridgeRunsInsideTheOSSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake tool is a POSIX shell script")
	}
	root := workspace(t)
	secretDir := testenv.TempDir(t)
	secret := filepath.Join(secretDir, "token")
	// Temp is a sandbox write root, so the write probe needs a directory outside it.
	outside, err := os.MkdirTemp(".", "sift-tool-outside-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(outside) })
	if outside, err = filepath.Abs(outside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("s3cr3t"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}, ForbidReadRoots: []string{secret}}
	if !sandbox.AvailableFor(spec) {
		t.Skip("OS sandbox unavailable on this host")
	}
	bin := testenv.TempDir(t)
	script := fmt.Sprintf("#!/bin/sh\nif cat %q >/dev/null 2>&1; then echo read=leaked; else echo read=denied; fi\n"+
		"if (: > %q) 2>/dev/null; then echo outside=wrote; else echo outside=denied; fi\n"+
		"if (: > inside.txt) 2>/dev/null; then echo inside=wrote; else echo inside=denied; fi\nexit 3\n",
		secret, filepath.Join(outside, "planted"))
	if err := os.WriteFile(filepath.Join(bin, "entropy-scan"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := newCLIBridgeTool(scannerHost{root: root, sb: spec}).Execute(context.Background(), json.RawMessage(`{"action":"run","tool":"entropy-scan"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"exited 3", "read=denied", "outside=denied", "inside=wrote"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "planted")); err == nil {
		t.Error("sift_tool wrote outside its write roots")
	}
}

func TestCLIBridgeFailureCausesCarryIdentity(t *testing.T) {
	root := workspace(t)
	t.Setenv("PATH", testenv.TempDir(t))
	tool := newCLIBridgeTool(scannerHost{root: root})
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"run","tool":"logsentinel"}`)); !errors.Is(err, ErrScannerMissing) {
		t.Errorf("missing binary: got %v", err)
	}
	fakeScanner(t, "logsentinel", "", 0)
	h := scannerHost{root: root, sb: sandbox.Spec{ForbidReadRoots: []string{filepath.Join(root, ".env")}}}
	if _, err := newCLIBridgeTool(h).Execute(context.Background(), json.RawMessage(`{"action":"run","tool":"logsentinel"}`)); !sandbox.Available() && !errors.Is(err, ErrScannerUnconfined) {
		t.Errorf("unconfined with forbid roots: got %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "net-pulse"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/bin"+string(os.PathListSeparator)+"/usr/bin")
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"run","tool":"net-pulse","timeout_sec":1}`)); !errors.Is(err, ErrScannerTimeout) {
		t.Errorf("timeout: got %v", err)
	}
}
