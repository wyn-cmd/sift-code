package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func fakeGhidra(t *testing.T) string {
	t.Helper()
	dir := testenv.TempDir(t)
	support := filepath.Join(dir, "support")
	if err := os.MkdirAll(support, 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
echo "$@" >> "$0.log"
import_path=""
process_name=""
action="overview"
target=""
project_dir="$1"
project_name="$2"
shift 2
while [ $# -gt 0 ]; do
  case "$1" in
    -import) import_path="$2"; shift 2 ;;
    -process) process_name="$2"; shift 2 ;;
    -noanalysis) shift ;;
    -postScript) post="$2"; shift 2; if [ $# -gt 0 ]; then action="$1"; shift; fi; if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then target="$1"; shift; fi ;;
    -deleteProject) shift ;;
    *) shift ;;
  esac
done
if [ -n "$process_name" ]; then
  if [ ! -f "$project_dir/$project_name.gpr" ]; then echo "no project $project_dir/$project_name.gpr" >&2; exit 1; fi
else
  if [ ! -f "$import_path" ]; then echo "missing import $import_path" >&2; exit 1; fi
  mkdir -p "$project_dir" && : > "$project_dir/$project_name.gpr"
fi
if [ ! -f "$post" ]; then echo "missing script $post" >&2; exit 1; fi
case "$action" in
  decompile)
    printf '{"program_name":"sample","function_name":"%s","address":"0x102000","return_type":"void","signature":"void win(void)","source":"void win(void) {\\nsystem(\\"/bin/sh\\");\\n}"}' "$target" > "$SIFT_GHIDRA_OUT" ;;
  xrefs)
    printf '%s' '{"program_name":"sample","address":"0x102000","function_name":"win","xrefs":[{"from_address":"0x101010","from_function":"main","to_address":"0x102000","ref_type":"UNCONDITIONAL_CALL"}]}' > "$SIFT_GHIDRA_OUT" ;;
  *)
    printf '%s' '{"program_name":"sample","language":"x86:LE:64:default","image_base":"0x100000","function_count":3,"functions":[{"name":"main","address":"0x101000","size":32,"signature":"int main(int, char **)"},{"name":"win","address":"0x102000","size":16,"signature":"void win(void)"},{"name":"helper","address":"0x103000","size":8,"signature":"void helper(void)"}],"imports":["printf","system"],"exports":["main"]}' > "$SIFT_GHIDRA_OUT" ;;
esac
`
	if err := os.WriteFile(filepath.Join(support, "analyzeHeadless"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fakeGhidraLog(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "support", "analyzeHeadless.log"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func writeSampleBinary(t *testing.T) string {
	t.Helper()
	root := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(root, "sample"), []byte("\x7fELF sample bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func runGhidra(t *testing.T, root, args string) (string, error) {
	t.Helper()
	tool := newGhidraInspectTool(scannerHost{root: root}, GhidraEndpoint{Getenv: os.Getenv})
	return tool.Execute(context.Background(), json.RawMessage(args))
}

func TestGhidraInspectActions(t *testing.T) {
	t.Setenv("GHIDRA_INSTALL_DIR", fakeGhidra(t))
	root := writeSampleBinary(t)
	out, err := runGhidra(t, root, `{"path":"sample"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"program: sample", "language: x86:LE:64:default", "functions: 3 total", "imports (2)", "printf", "main", "win"} {
		if !strings.Contains(out, want) {
			t.Errorf("overview output lacks %q:\n%s", want, out)
		}
	}
	out, err = runGhidra(t, root, `{"path":"sample","action":"functions","filter":"win"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `functions matching "win": 1`) || !strings.Contains(out, "void win(void)") || strings.Contains(out, "int main") {
		t.Errorf("filtered functions output:\n%s", out)
	}
	out, err = runGhidra(t, root, `{"path":"sample","action":"decompile","function":"win"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "function: win @ 0x102000") || !strings.Contains(out, `system("/bin/sh")`) {
		t.Errorf("decompile output:\n%s", out)
	}
	out, err = runGhidra(t, root, `{"path":"sample","action":"xrefs","target":"win"}`)
	if err != nil {
		t.Fatal(err)
	}
	if (!strings.Contains(out, "0x101010") || !strings.Contains(out, "UNCONDITIONAL_CALL")) || !strings.Contains(out, "main") {
		t.Errorf("xrefs output:\n%s", out)
	}
}

func TestGhidraInspectRefusesBadInputAndMissingHeadless(t *testing.T) {
	t.Setenv("GHIDRA_INSTALL_DIR", fakeGhidra(t))
	root := writeSampleBinary(t)
	cases := []string{
		`{"path":"../outside"}`,
		`{"path":"."}`,
		`{"path":"sample","action":"bogus"}`,
		`{"path":"sample","action":"decompile"}`,
		`{"path":"sample","action":"xrefs"}`,
		`{"path":"sample","action":"decompile","function":"-bad"}`,
	}
	for _, c := range cases {
		if _, err := runGhidra(t, root, c); err == nil {
			t.Errorf("%s: expected refusal", c)
		}
	}
	t.Setenv("GHIDRA_INSTALL_DIR", "")
	t.Setenv("PATH", testenv.TempDir(t))
	if _, err := runGhidra(t, root, `{"path":"sample"}`); !errors.Is(err, ErrGhidraMissing) {
		t.Fatalf("missing Ghidra err = %v, want ErrGhidraMissing", err)
	}
}

func TestGhidraInspectReportsMissingOutput(t *testing.T) {
	dir := testenv.TempDir(t)
	support := filepath.Join(dir, "support")
	if err := os.MkdirAll(support, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho 'headless failed' >&2\nexit 0\n"
	if err := os.WriteFile(filepath.Join(support, "analyzeHeadless"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHIDRA_INSTALL_DIR", dir)
	root := writeSampleBinary(t)
	if _, err := runGhidra(t, root, `{"path":"sample"}`); !errors.Is(err, ErrGhidraOutput) || !strings.Contains(err.Error(), "headless failed") {
		t.Fatalf("err = %v, want ErrGhidraOutput with stderr", err)
	}
}

func TestGhidraInspectReusesCachedProject(t *testing.T) {
	dir := fakeGhidra(t)
	t.Setenv("GHIDRA_INSTALL_DIR", dir)
	root := writeSampleBinary(t)
	cache := testenv.TempDir(t)
	tool := newGhidraInspectTool(scannerHost{root: root}, GhidraEndpoint{Getenv: os.Getenv, CacheDir: cache})
	call := func(args string) string {
		t.Helper()
		out, err := tool.Execute(context.Background(), json.RawMessage(args))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	call(`{"path":"sample"}`)
	call(`{"path":"sample","action":"functions","filter":"win"}`)
	out := call(`{"path":"sample","action":"decompile","function":"win"}`)
	if !strings.Contains(out, "function: win @ 0x102000") {
		t.Fatalf("decompile output:\n%s", out)
	}
	log := fakeGhidraLog(t, dir)
	if len(log) != 3 {
		t.Fatalf("headless invocations = %d, want 3: %v", len(log), log)
	}
	if !strings.Contains(log[0], "-import") || strings.Contains(log[0], "-deleteProject") {
		t.Errorf("first invocation = %q, want import without deleteProject", log[0])
	}
	for i := 1; i < 3; i++ {
		if !strings.Contains(log[i], "-process sample") || !strings.Contains(log[i], "-noanalysis") || strings.Contains(log[i], "-import") {
			t.Errorf("invocation %d = %q, want cached -process sample -noanalysis", i, log[i])
		}
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("cache entries = %v, err %v", entries, err)
	}
	// A changed binary has a new digest and is imported fresh.
	if err := os.WriteFile(filepath.Join(root, "sample"), []byte("\x7fELF changed bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	call(`{"path":"sample"}`)
	log = fakeGhidraLog(t, dir)
	if !strings.Contains(log[3], "-import") {
		t.Errorf("changed binary invocation = %q, want fresh import", log[3])
	}
	// A changed Ghidra install invalidates the cached project.
	script := filepath.Join(dir, "support", "analyzeHeadless")
	f, err := os.OpenFile(script, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("# changed\n")
	_ = f.Close()
	call(`{"path":"sample"}`)
	log = fakeGhidraLog(t, dir)
	if !strings.Contains(log[4], "-import") {
		t.Errorf("changed Ghidra invocation = %q, want fresh import", log[4])
	}
}

func TestGhidraInspectFallsBackWhenCacheLocked(t *testing.T) {
	dir := fakeGhidra(t)
	t.Setenv("GHIDRA_INSTALL_DIR", dir)
	root := writeSampleBinary(t)
	cache := testenv.TempDir(t)
	key, err := ghidraFileDigest(filepath.Join(root, "sample"))
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(cache, key+".lock")
	if err := os.MkdirAll(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := newGhidraInspectTool(scannerHost{root: root}, GhidraEndpoint{Getenv: os.Getenv, CacheDir: cache})
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"sample"}`))
	if err != nil || !strings.Contains(out, "program: sample") {
		t.Fatalf("locked run out=%q err=%v", out, err)
	}
	if _, err := os.Stat(filepath.Join(cache, key)); !os.IsNotExist(err) {
		t.Errorf("locked run wrote a cached project: %v", err)
	}
}

func TestPruneGhidraCacheKeepsNewest(t *testing.T) {
	base := testenv.TempDir(t)
	now := time.Now()
	for i := 0; i < 8; i++ {
		key := fmt.Sprintf("k%d", i)
		dir := filepath.Join(base, key)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		meta := filepath.Join(dir, "meta.json")
		if err := os.WriteFile(meta, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		mod := now.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(meta, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	pruneGhidraCache(base, "k7")
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != ghidraCacheMaxProjects {
		t.Fatalf("cached projects = %d, want %d: %v", len(entries), ghidraCacheMaxProjects, entries)
	}
	for _, gone := range []string{"k0", "k1"} {
		if _, err := os.Stat(filepath.Join(base, gone)); !os.IsNotExist(err) {
			t.Errorf("old entry %s was kept", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "k7")); err != nil {
		t.Errorf("kept entry removed: %v", err)
	}
}
