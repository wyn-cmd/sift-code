package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
import_path=""
post=""
action="overview"
target=""
while [ $# -gt 0 ]; do
  case "$1" in
    -import) import_path="$2"; shift 2 ;;
    -postScript) post="$2"; shift 2; if [ $# -gt 0 ]; then action="$1"; shift; fi; if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then target="$1"; shift; fi ;;
    -deleteProject) shift ;;
    *) shift ;;
  esac
done
if [ ! -f "$import_path" ]; then echo "missing import $import_path" >&2; exit 1; fi
if [ ! -f "$post" ]; then echo "missing script $post" >&2; exit 1; fi
case "$action" in
  decompile)
    printf '{"function_name":"%s","address":"0x102000","return_type":"void","signature":"void win(void)","source":"void win(void) {\\nsystem(\\"/bin/sh\\");\\n}"}' "$target" > "$SIFT_GHIDRA_OUT" ;;
  xrefs)
    printf '%s' '{"address":"0x102000","function_name":"win","xrefs":[{"from_address":"0x101010","from_function":"main","to_address":"0x102000","ref_type":"UNCONDITIONAL_CALL"}]}' > "$SIFT_GHIDRA_OUT" ;;
  *)
    printf '%s' '{"program_name":"sample","language":"x86:LE:64:default","image_base":"0x100000","function_count":3,"functions":[{"name":"main","address":"0x101000","size":32,"signature":"int main(int, char **)"},{"name":"win","address":"0x102000","size":16,"signature":"void win(void)"},{"name":"helper","address":"0x103000","size":8,"signature":"void helper(void)"}],"imports":["printf","system"],"exports":["main"]}' > "$SIFT_GHIDRA_OUT" ;;
esac
`
	if err := os.WriteFile(filepath.Join(support, "analyzeHeadless"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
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
