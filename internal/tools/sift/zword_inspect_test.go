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
)

func writeFakeZword(t *testing.T, dir, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake shell script zword test is Unix-only")
	}
	p := filepath.Join(dir, "zword")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestZwordInspectFakeActions(t *testing.T) {
	root := t.TempDir()
	binDir := t.TempDir()
	cache := t.TempDir()
	sample := filepath.Join(root, "sample.elf")
	sampleB := filepath.Join(root, "sample_v2.elf")
	if err := os.WriteFile(sample, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sampleB, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 1}, 0o644); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(binDir, "args.log")
	fake := writeFakeZword(t, binDir, `
printf '%s\n' "$*" >> "`+argsLog+`"
cmd="$1"
case "$cmd" in
  inspect)
    printf '{"kind":"elf","image":{"architecture":"x86_64","entry":"0x1000"}}\n'
    ;;
  decompile)
    printf 'int main(void) {\n  return 0;\n}\n'
    ;;
  diff)
    printf '{"status":"complete","changed":1,"added":0,"removed":0}\n'
    ;;
  emulate)
    printf '{"status":"complete","stopped":"returned","return_value":"0x2a"}\n'
    ;;
  find-string)
    printf '{"status":"preparing","matches":[]}\n'
    ;;
  *)
    printf '{"status":"complete","command":"%s","matches":[{"name":"main","address":"0x1000"}]}\n' "$cmd"
    ;;
esac
`)

	t.Setenv("ZWORD_BIN", fake)
	tool := newZwordInspectTool(scannerHost{root: root}, ZwordEndpoint{Getenv: os.Getenv, CacheDir: cache})

	cases := []struct {
		name string
		args map[string]any
		want []string
	}{
		{
			name: "overview",
			args: map[string]any{"path": "sample.elf"},
			want: []string{"action=overview", `"architecture": "x86_64"`},
		},
		{
			name: "find_function_contains",
			args: map[string]any{"path": "sample.elf", "action": "find_function", "target": "mai", "contains": true},
			want: []string{"action=find_function", `"command": "find-function"`},
		},
		{
			name: "decompile_text",
			args: map[string]any{"path": "sample.elf", "action": "decompile", "function": "main"},
			want: []string{"action=decompile", "source:", "int main(void)"},
		},
		{
			name: "caller_args",
			args: map[string]any{"path": "sample.elf", "action": "caller_args", "target": "open", "arg_index": 2},
			want: []string{"action=caller_args", `"command": "caller-args"`},
		},
		{
			name: "find_string_preparing_note",
			args: map[string]any{"path": "sample.elf", "action": "find_string", "target": "secret"},
			want: []string{"status=preparing", "retry with a larger budget_ms"},
		},
		{
			name: "diff",
			args: map[string]any{"path": "sample.elf", "path_b": "sample_v2.elf", "action": "diff"},
			want: []string{"./sample.elf vs ./sample_v2.elf (action=diff)", `"changed": 1`},
		},
		{
			name: "emulate",
			args: map[string]any{"path": "sample.elf", "action": "emulate", "target": "calc", "emulate_args": []string{"42", "str:hi"}, "max_instructions": 5000},
			want: []string{"action=emulate", `"return_value": "0x2a"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.args)
			out, err := tool.Execute(context.Background(), raw)
			if err != nil {
				t.Fatalf("Execute(%s): %v", tc.name, err)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output missing %q:\n%s", w, out)
				}
			}
		})
	}

	logged, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("reading args log: %v", err)
	}
	logStr := string(logged)
	for _, wantArg := range []string{"--store " + cache, "--contains", "--arg 2", "--arg=42", "--arg=str:hi", "--max-instructions 5000", "--text"} {
		if !strings.Contains(logStr, wantArg) {
			t.Errorf("args log missing %q:\n%s", wantArg, logStr)
		}
	}
}

func TestZwordInspectValidationAndMissing(t *testing.T) {
	root := t.TempDir()
	sample := filepath.Join(root, "sample.elf")
	if err := os.WriteFile(sample, []byte{0x7f, 'E', 'L', 'F'}, 0o644); err != nil {
		t.Fatal(err)
	}
	tool := newZwordInspectTool(scannerHost{root: root}, ZwordEndpoint{
		Getenv: func(string) string { return "" },
	})

	bad := []string{
		`{"path":"sample.elf","action":"patch"}`,
		`{"path":"sample.elf","action":"decompile"}`,
		`{"path":"sample.elf","action":"diff"}`,
		`{"path":"sample.elf","action":"decompile","target":"-bad"}`,
		`{"path":"../outside.elf"}`,
		`{"path":"sample.elf","action":"emulate","target":"f","detail":"verbose"}`,
	}
	for _, raw := range bad {
		if _, err := tool.Execute(context.Background(), json.RawMessage(raw)); !errors.Is(err, ErrZwordRejected) && err == nil {
			t.Errorf("expected error for %s, got nil", raw)
		}
	}

	t.Setenv("PATH", t.TempDir())
	_, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"sample.elf"}`))
	if !errors.Is(err, ErrZwordMissing) {
		t.Fatalf("expected ErrZwordMissing, got %v", err)
	}
}

func TestZwordInspectRealBinary(t *testing.T) {
	zwordBin := strings.TrimSpace(os.Getenv("ZWORD_BIN"))
	if zwordBin == "" {
		t.Skip("set ZWORD_BIN to run real zword integration test")
	}
	srcBin := "/usr/bin/true"
	data, err := os.ReadFile(srcBin)
	if err != nil {
		t.Skipf("cannot read %s: %v", srcBin, err)
	}
	root := t.TempDir()
	cache := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "true.elf"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	tool := newZwordInspectTool(scannerHost{root: root}, ZwordEndpoint{
		Getenv:   os.Getenv,
		CacheDir: cache,
	})

	// 1. overview
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"true.elf","action":"overview"}`))
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if !strings.Contains(out, `"elf"`) || !strings.Contains(out, `"x86_64"`) {
		t.Fatalf("unexpected overview:\n%s", out)
	}

	// 2. find_function
	out, err = tool.Execute(context.Background(), json.RawMessage(`{"path":"true.elf","action":"find_function","target":"main","budget_ms":30000}`))
	if err != nil {
		t.Fatalf("find_function: %v", err)
	}
	if !strings.Contains(out, `"main"`) {
		t.Fatalf("unexpected find_function:\n%s", out)
	}

	// 3. decompile
	out, err = tool.Execute(context.Background(), json.RawMessage(`{"path":"true.elf","action":"decompile","function":"main","budget_ms":30000}`))
	if err != nil {
		t.Fatalf("decompile: %v", err)
	}
	if !strings.Contains(out, "source:") || !strings.Contains(out, "strrchr") {
		t.Fatalf("unexpected decompile:\n%s", out)
	}

	// 4. find_string
	out, err = tool.Execute(context.Background(), json.RawMessage(`{"path":"true.elf","action":"find_string","target":"/.libs/","budget_ms":30000}`))
	if err != nil {
		t.Fatalf("find_string: %v", err)
	}
	if !strings.Contains(out, "/.libs/") {
		t.Fatalf("unexpected find_string:\n%s", out)
	}

	// 5. diff (same file vs itself -> 0 changed)
	out, err = tool.Execute(context.Background(), json.RawMessage(`{"path":"true.elf","path_b":"true.elf","action":"diff","budget_ms":30000}`))
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if !strings.Contains(out, "action=diff") {
		t.Fatalf("unexpected diff:\n%s", out)
	}

	// 6. function_at, callers, callees, xrefs, caller_args, search_bytes
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"function_at", `{"path":"true.elf","action":"function_at","target":"0x3960","budget_ms":30000}`, `"action=function_at"`},
		{"callers", `{"path":"true.elf","action":"callers","target":"strrchr","budget_ms":30000}`, `"status"`},
		{"callees", `{"path":"true.elf","action":"callees","target":"main","budget_ms":30000}`, `"status"`},
		{"xrefs", `{"path":"true.elf","action":"xrefs","target":"main","budget_ms":30000}`, `"status"`},
		{"caller_args", `{"path":"true.elf","action":"caller_args","target":"strrchr","arg_index":2,"budget_ms":30000}`, `"status"`},
		{"search_bytes", `{"path":"true.elf","action":"search_bytes","target":"7f 45 4c 46","budget_ms":30000}`, `"status"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tool.Execute(context.Background(), json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if tc.name == "function_at" {
				if !strings.Contains(out, "action=function_at") || !strings.Contains(out, `"main"`) {
					t.Fatalf("unexpected %s:\n%s", tc.name, out)
				}
				return
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("unexpected %s (missing %s):\n%s", tc.name, tc.want, out)
			}
		})
	}
}
