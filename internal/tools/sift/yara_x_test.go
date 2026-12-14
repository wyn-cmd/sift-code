package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// fakeYr installs a yr that records its argv & the scan list it was handed,
// then prints stdout; PATH holds nothing else, so auto cannot find yara.
func fakeYr(t *testing.T, stdout string) (argsFile, listFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake yr is a POSIX shell script")
	}
	dir := testenv.TempDir(t)
	argsFile, listFile = filepath.Join(dir, "args"), filepath.Join(dir, "list")
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\neval last=\\${$#}\n/bin/cat \"$last\" > " + listFile + "\n/bin/cat " + filepath.Join(dir, "out") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "yr"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return argsFile, listFile
}

const yrFixture = `{"path":"./samples/a.bin","rules":[{"identifier":"SuspiciousPE","strings":[{"identifier":"$mz","offset":64,"match":"MZ"},{"identifier":"$secret","offset":128,"match":"hunter2"}]}]}
{"path":"./samples/deep/b.txt","rules":[{"identifier":"Webshell","strings":[]}]}
`

func TestYaraXScansAHostBuiltListThatSkipsSymlinks(t *testing.T) {
	root := workspace(t, "rules.yar", "samples/a.bin", "samples/deep/b.txt")
	outside := filepath.Join(testenv.TempDir(t), "secret")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "samples", "link")); err != nil {
		t.Fatal(err)
	}
	argsFile, listFile := fakeYr(t, yrFixture)
	out, err := newYaraScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"rules":"rules.yar","path":"samples","show_strings":true}`))
	if err != nil {
		t.Fatal(err)
	}
	args := readLines(t, argsFile)
	if got := strings.Join(args[:len(args)-1], " "); got != "scan -w --output-format ndjson --print-strings=1 --scan-list ./rules.yar" {
		t.Errorf("argv = %q", got)
	}
	list := readLines(t, listFile)
	want := []string{"./samples/a.bin", "./samples/deep/b.txt"}
	if strings.Join(list, ",") != strings.Join(want, ",") {
		t.Errorf("scan list = %v, want %v (symlink must be skipped)", list, want)
	}
	for _, w := range []string{"yara_scan (yara-x): 2 matches, 2 distinct rules, 2 files", "SuspiciousPE -> ./samples/a.bin [0x40:$mz, 0x80:$secret]", "Webshell -> ./samples/deep/b.txt"} {
		if !strings.Contains(out, w) {
			t.Errorf("output missing %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("matched data leaked:\n%s", out)
	}
	if last := args[len(args)-1]; last != "-" {
		t.Errorf("scan list operand = %q; it must come on stdin, since the sandbox's /tmp is private", last)
	}
}

func TestYaraXNonRecursiveListsOnlyTopLevelFiles(t *testing.T) {
	root := workspace(t, "rules.yar", "samples/a.bin", "samples/deep/b.txt")
	_, listFile := fakeYr(t, "")
	out, err := newYaraScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"rules":"rules.yar","path":"samples","recursive":false,"engine":"yara-x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, listFile); len(got) != 1 || got[0] != "./samples/a.bin" {
		t.Errorf("scan list = %v", got)
	}
	if !strings.Contains(out, "0 matches") {
		t.Errorf("out:\n%s", out)
	}
}

func TestYaraRefusesNamespaceColonAndUnknownEngines(t *testing.T) {
	root := workspace(t, "ns:rules.yar", "rules.yar")
	fakeYr(t, "")
	tl := newYaraScanTool(scannerHost{root: root})
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"rules":"ns:rules.yar"}`)); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Errorf("colon rules path: got %v", err)
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"rules":"rules.yar","engine":"clamav"}`)); !errors.Is(err, ErrYaraEngine) {
		t.Errorf("unknown engine: got %v", err)
	}
	t.Setenv("PATH", testenv.TempDir(t))
	_, err := tl.Execute(context.Background(), json.RawMessage(`{"rules":"rules.yar"}`))
	if !errors.Is(err, ErrYaraEngine) || !errors.Is(err, ErrScannerMissing) {
		t.Errorf("no engine installed: got %v", err)
	}
}

func TestYaraXCompileFailureCarriesScannerOutputIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake yr is a POSIX shell script")
	}
	root := workspace(t, "bad.yar", "s.txt")
	dir := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "yr"), []byte("#!/bin/sh\necho 'error[E001]: syntax error' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	_, err := newYaraScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"rules":"bad.yar","path":"s.txt"}`))
	if !errors.Is(err, ErrScannerOutput) || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("compile failure: got %v", err)
	}
}
