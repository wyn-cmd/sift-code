package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// A uv that may only download a Python when told to (python-downloads = "manual",
// as Fedora's packaged uv ships) still gets one: setup installs it explicitly.
func TestNornirSetupInstallsItsPythonExplicitly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake uv is a shell script")
	}
	dir := testenv.TempDir(t)
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "uv.log")
	fake := "#!/bin/sh\necho \"$*\" >> " + log + "\n" +
		"case \"$1\" in venv) [ -f " + filepath.Join(dir, "installed") + " ] || { echo 'No interpreter found for Python 3.12' >&2; exit 2; };; " +
		"python) touch " + filepath.Join(dir, "installed") + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "uv"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("HOME", dir)
	t.Setenv("REASONIX_HOME", filepath.Join(dir, "home"))
	t.Setenv("REASONIX_STATE_HOME", filepath.Join(dir, "home"))

	var stdout, stderr bytes.Buffer
	if code := nornirSetup(&stdout, &stderr); code != 0 {
		t.Fatalf("setup exit %d: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(calls) != 3 || calls[0] != "python install 3.12" || !strings.HasPrefix(calls[1], "venv --clear --python 3.12 ") || !strings.HasPrefix(calls[2], "pip install ") {
		t.Fatalf("uv calls = %q", calls)
	}
}
