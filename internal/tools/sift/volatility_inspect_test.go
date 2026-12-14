package sift

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func TestVolatilityPluginAllowlist(t *testing.T) {
	if _, args, err := validateVolatilityPlugin("windows.pslist", 1234, ""); err != nil || !slices.Equal(args, []string{"--pid", "1234"}) {
		t.Fatalf("windows.pslist with pid failed: args=%v err=%v", args, err)
	}
	if _, args, err := validateVolatilityPlugin("windows.registry.printkey", 0, `Software\Microsoft\Windows\CurrentVersion\Run`); err != nil || len(args) != 2 || args[0] != "--key" {
		t.Fatalf("windows.registry.printkey with key failed: args=%v err=%v", args, err)
	}
	for _, rejected := range []struct {
		plugin string
		pid    int
		key    string
	}{
		{"windows.hashdump", 0, ""},
		{"windows.cachedump", 0, ""},
		{"windows.lsadump", 0, ""},
		{"evil.plugin", 0, ""},
		{"windows.netscan", 42, ""},
		{"windows.pslist", -1, ""},
		{"windows.pslist", 0, `Software\Run`},
		{"windows.registry.printkey", 0, "--dump"},
		{"windows.registry.printkey", 0, "Software;rm -rf /"},
	} {
		if _, _, err := validateVolatilityPlugin(rejected.plugin, rejected.pid, rejected.key); !errors.Is(err, ErrVolatilityPluginRejected) {
			t.Errorf("validateVolatilityPlugin(%q, %d, %q) err = %v, want ErrVolatilityPluginRejected", rejected.plugin, rejected.pid, rejected.key, err)
		}
	}
}

func TestVolatilityConfigValidation(t *testing.T) {
	symDir := testenv.TempDir(t)
	h := newVolatilityHost(testenv.TempDir(t), VolatilityEndpoint{Runtime: "podman", Image: "local/vol3:v1", Memory: "6g", CPUs: "1.5", SymbolsDir: symDir})
	if _, err := h.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, bad := range []VolatilityEndpoint{
		{Runtime: "lxc"},
		{Image: "--privileged"},
		{Image: "bad image"},
		{Memory: "0g"},
		{Memory: "unlimited"},
		{CPUs: "0"},
		{CPUs: "128"},
		{CPUs: "two"},
		{SymbolsDir: filepath.Join(symDir, "does-not-exist")},
	} {
		if _, err := newVolatilityHost(testenv.TempDir(t), bad).validate(); !errors.Is(err, ErrVolatilityConfig) {
			t.Errorf("validate(%+v) err = %v, want ErrVolatilityConfig", bad, err)
		}
	}
}

func TestVolatilityResolveImageFileConfinement(t *testing.T) {
	root := testenv.TempDir(t)
	outside := testenv.TempDir(t)
	outsideFile := filepath.Join(outside, "escape.raw")
	if err := os.WriteFile(outsideFile, []byte("MEMDUMP"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(root, "case.raw")
	if err := os.WriteFile(good, []byte("MEMDUMP"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(root, "empty.raw")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.raw")
	if err := os.Symlink(outsideFile, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	h := newVolatilityHost(root, VolatilityEndpoint{})
	got, err := h.resolveImageFile("case.raw")
	if err != nil || !strings.HasSuffix(got, "case.raw") {
		t.Fatalf("resolveImageFile(case.raw) = %q, %v", got, err)
	}
	if _, err := h.resolveImageFile("../outside.raw"); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("traversal err = %v, want ErrPathOutsideWorkspace", err)
	}
	if _, err := h.resolveImageFile("link.raw"); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("symlink escape err = %v, want ErrPathOutsideWorkspace", err)
	}
	if _, err := h.resolveImageFile("empty.raw"); !errors.Is(err, ErrVolatilityImageFile) {
		t.Errorf("empty file err = %v, want ErrVolatilityImageFile", err)
	}
	if _, err := h.resolveImageFile("missing.raw"); !errors.Is(err, ErrVolatilityImageFile) {
		t.Errorf("missing file err = %v, want ErrVolatilityImageFile", err)
	}
}

func TestVolatilityRunArgsAreHardenedAndOffline(t *testing.T) {
	symDir := testenv.TempDir(t)
	h := newVolatilityHost(testenv.TempDir(t), VolatilityEndpoint{Image: "local/vol3:pinned", Memory: "4g", CPUs: "2", SymbolsDir: symDir})
	ep, err := h.validate()
	if err != nil {
		t.Fatal(err)
	}
	args := h.runArgs(ep, "sift-code-vol-deadbeef", "/work/mem.raw", "windows.pstree", []string{"--pid", "444"})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"run --rm --pull never",
		"--name sift-code-vol-deadbeef",
		"--network none",
		"--read-only",
		"--tmpfs /tmp:rw,noexec,nosuid,size=256m",
		"-e HOME=/tmp",
		"-e XDG_CACHE_HOME=/tmp/.cache",
		"--memory 4g",
		"--cpus 2",
		"--pids-limit 256",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--security-opt label=disable",
		"--mount type=bind,src=/work/mem.raw,dst=/evidence/image,readonly",
		"--mount type=bind,src=" + symDir + ",dst=/symbols,readonly",
		"local/vol3:pinned --offline -r json -f /evidence/image -s /symbols windows.pstree --pid 444",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in args: %s", want, joined)
		}
	}
}

func TestVolatilityParseJSONFlattensTree(t *testing.T) {
	sample := `[
		{"PID": 4, "PPID": 0, "ImageFileName": "System", "__children": [
			{"PID": 400, "PPID": 4, "ImageFileName": "smss.exe", "__children": [
				{"PID": 520, "PPID": 400, "ImageFileName": "csrss.exe", "__children": []}
			]}
		]}
	]`
	cols, rows, err := parseVolatilityJSON([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if !slices.Contains(cols, "depth") || slices.Contains(cols, "__children") {
		t.Fatalf("unexpected cols: %v", cols)
	}
	depthIdx := slices.Index(cols, "depth")
	wantDepths := []string{"0", "1", "2"}
	for i, d := range wantDepths {
		if rows[i][depthIdx] != d {
			t.Errorf("row %d depth = %q, want %q", i, rows[i][depthIdx], d)
		}
	}
}

func TestVolatilityToolExecuteStubRuntime(t *testing.T) {
	root := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(root, "dump.raw"), []byte("RAW"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newVolatilityInspectTool(root, VolatilityEndpoint{Runtime: "podman", Image: "local/vol3:test"})
	tool.host.lookPath = func(bin string) (string, error) {
		if bin == "podman" {
			return "/usr/bin/podman", nil
		}
		return "", errors.New("not found")
	}
	imageExists := false
	tool.host.inspect = func(ctx context.Context, bin string, args ...string) (string, error) {
		if !imageExists {
			return "", errors.New("no such image")
		}
		return "{}", nil
	}
	var gotArgs []string
	tool.host.run = func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
		gotArgs = args
		return scannerResult{stdout: []byte(`[{"PID": 1337, "ImageFileName": "beacon.exe", "__children": []}]`)}, nil
	}

	// Missing local image fails cleanly without starting a container.
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"dump.raw","plugin":"windows.pslist"}`)); !errors.Is(err, ErrVolatilityImageMissing) {
		t.Fatalf("missing image err = %v, want ErrVolatilityImageMissing", err)
	}
	if len(gotArgs) != 0 {
		t.Fatalf("container ran despite missing image: %v", gotArgs)
	}

	// Present image runs offline and renders rows.
	imageExists = true
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"dump.raw","plugin":"windows.pslist","pid":1337}`))
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(out, "beacon.exe") || !strings.Contains(out, "volatility windows.pslist (dump.raw): 1 rows") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestVolatilityFilterAndErrorPaths(t *testing.T) {
	root := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(root, "dump.raw"), []byte("RAW"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newVolatilityInspectTool(root, VolatilityEndpoint{Runtime: "podman", Image: "local/vol3:test"})
	tool.host.lookPath = func(bin string) (string, error) { return "/usr/bin/podman", nil }
	tool.host.nextName = func() string { return "sift-code-vol-test123" }

	var cleaned []string
	tool.host.inspect = func(ctx context.Context, bin string, args ...string) (string, error) {
		if len(args) >= 3 && args[0] == "rm" && args[1] == "-f" {
			cleaned = append(cleaned, args[2])
		}
		return "{}", nil
	}

	// Filter narrows parsed rows case-insensitively before max_rows truncation.
	tool.host.run = func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte(`[
			{"PID": 4, "ImageFileName": "System", "__children": []},
			{"PID": 1337, "ImageFileName": "Beacon.exe", "__children": []},
			{"PID": 2000, "ImageFileName": "svchost.exe", "__children": []}
		]`)}, nil
	}
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"dump.raw","plugin":"windows.pslist","filter":"beacon"}`))
	if err != nil {
		t.Fatalf("filtered Execute failed: %v", err)
	}
	if !strings.Contains(out, `matched 1/3`) || !strings.Contains(out, "Beacon.exe") || strings.Contains(out, "svchost.exe") {
		t.Fatalf("unexpected filtered output: %s", out)
	}

	// Non-zero exit with empty JSON array and missing-symbol stderr surfaces a hint.
	tool.host.run = func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte(`[]`), stderr: "Unsatisfied requirement plugins.Linux: missing symbol table", exitCode: 1}, nil
	}
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"dump.raw","plugin":"linux.pslist"}`)); !errors.Is(err, ErrVolatilityOutput) || !strings.Contains(err.Error(), "symbols_dir") {
		t.Fatalf("missing symbol err = %v, want ErrVolatilityOutput with symbols_dir hint", err)
	}

	// Timeout triggers best-effort rm -f on the container name.
	tool.host.run = func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
		return scannerResult{}, ErrVolatilityTimeout
	}
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"dump.raw","plugin":"windows.pslist"}`)); !errors.Is(err, ErrVolatilityTimeout) {
		t.Fatalf("timeout err = %v, want ErrVolatilityTimeout", err)
	}
	if !slices.Equal(cleaned, []string{"sift-code-vol-test123"}) {
		t.Fatalf("timeout cleanup called rm -f on %v, want [sift-code-vol-test123]", cleaned)
	}
}

// The default image has no upstream registry entry, so pull builds it from the
// embedded recipe; an image the user names is pulled as named.
func TestPullVolatilityBuildsTheDefaultFromThePinnedRecipe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake runtime is a shell script")
	}
	dir := testenv.TempDir(t)
	log := filepath.Join(dir, "calls")
	fake := filepath.Join(dir, "podman")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\n" +
		"if [ \"$1\" = build ]; then cat \"$5\" > " + filepath.Join(dir, "recipe") + "; fi\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errb bytes.Buffer
	img, err := PullVolatility(context.Background(), VolatilityEndpoint{Runtime: "podman"}, &out, &errb)
	if err != nil || img != VolatilityDefaultImage {
		t.Fatalf("default pull = %q, %v (%s)", img, err, errb.String())
	}
	recipe, _ := os.ReadFile(filepath.Join(dir, "recipe"))
	for _, want := range []string{"python:3.12-slim@sha256:", "volatility3==2.28.2 --hash=sha256:", "--require-hashes", "--no-deps", "ENTRYPOINT [\"vol\"]"} {
		if !strings.Contains(string(recipe), want) {
			t.Errorf("recipe the runtime built lacks %q:\n%s", want, recipe)
		}
	}
	if _, err := PullVolatility(context.Background(), VolatilityEndpoint{Runtime: "podman", Image: "registry.example/vol3:1"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "build -t "+VolatilityDefaultImage+" -f ") || calls[1] != "pull registry.example/vol3:1" {
		t.Fatalf("runtime calls = %q", calls)
	}
}
