package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/sandbox"
)

// fakeScanner installs an executable named bin on PATH that records its argv
// and selected env vars next to itself, then prints stdout and exits with code.
func fakeScanner(t *testing.T, bin, stdout string, code int, envKeys ...string) (argsFile, envFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake scanners are POSIX shell scripts")
	}
	dir := testenv.TempDir(t)
	argsFile, envFile = filepath.Join(dir, "args"), filepath.Join(dir, "env")
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	script.WriteString("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n: > " + envFile + "\n")
	for _, k := range envKeys {
		script.WriteString("echo " + k + "=$" + k + " >> " + envFile + "\n")
	}
	script.WriteString("cat " + filepath.Join(dir, "out") + "\nexit " + string(rune('0'+code)) + "\n")
	if err := os.WriteFile(filepath.Join(dir, bin), []byte(script.String()), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile, envFile
}

func readLines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func workspace(t *testing.T, files ...string) string {
	t.Helper()
	dir := testenv.TempDir(t)
	for _, f := range files {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const semgrepFixture = `{"results":[
 {"check_id":"python.lang.security.audit.eval","path":"app.py","start":{"line":7},"extra":{"message":"Detected eval","severity":"WARNING"}},
 {"check_id":"python.sqli","path":"db.py","start":{"line":3},"extra":{"message":"SQL injection","severity":"ERROR"}}],
 "errors":[{"level":"warn","message":"Syntax error in broken.py"}]}`

func TestSemgrepScanRunsWithMetricsOffAndRendersBySeverity(t *testing.T) {
	root := workspace(t, "app.py", ".semgrep.yml")
	argsFile, envFile := fakeScanner(t, "semgrep", semgrepFixture, 0, "SEMGREP_SEND_METRICS")
	out, err := newSemgrepScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"app.py"}`))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"scan --json --metrics=off --disable-version-check", "--config ./.semgrep.yml", "-- ./app.py"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q missing %q", args, want)
		}
	}
	if env := readLines(t, envFile); env[0] != "SEMGREP_SEND_METRICS=off" {
		t.Errorf("env = %v", env)
	}
	if !strings.Contains(out, "2 findings (ERROR=1 WARNING=1 INFO=0), 1 scan errors") {
		t.Errorf("summary:\n%s", out)
	}
	if strings.Index(out, "python.sqli db.py:3") > strings.Index(out, "app.py:7") {
		t.Errorf("ERROR finding should list before WARNING:\n%s", out)
	}
}

func TestSemgrepRendersCWEMetadata(t *testing.T) {
	var rep semgrepReport
	fixture := `{"results":[
	 {"check_id":"r.sqli","path":"db.py","start":{"line":3},"extra":{"message":"SQL injection","severity":"ERROR","metadata":{"cwe":["CWE-89: SQL Injection"],"owasp":["A03:2021 - Injection"],"confidence":"HIGH","category":"security","references":["https://cwe.mitre.org/data/definitions/89.html"]}}},
	 {"check_id":"r.xss","path":"a.js","start":{"line":1},"extra":{"message":"XSS","severity":"WARNING","metadata":{"cwe":"CWE-79: XSS"}}}]}`
	if err := json.Unmarshal([]byte(fixture), &rep); err != nil {
		t.Fatal(err)
	}
	out := renderSemgrep(rep, 50)
	for _, want := range []string{"CWE-89", "A03:2021", "confidence HIGH", "CWE-79"} {
		if !strings.Contains(out, want) {
			t.Errorf("semgrep render lacks %q:\n%s", want, out)
		}
	}
}

func TestSemgrepKeepsItsSettingsOutOfHome(t *testing.T) {
	root := workspace(t, "app.py", ".semgrep.yml")
	_, envFile := fakeScanner(t, "semgrep", semgrepFixture, 0, "SEMGREP_SETTINGS_FILE", "SEMGREP_LOG_FILE")
	if _, err := newSemgrepScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"app.py"}`)); err != nil {
		t.Fatal(err)
	}
	env := readLines(t, envFile)
	settings := strings.TrimPrefix(env[0], "SEMGREP_SETTINGS_FILE=")
	if settings == "" || strings.HasPrefix(settings, os.Getenv("HOME")) || !strings.HasPrefix(env[1], "SEMGREP_LOG_FILE="+filepath.Dir(settings)) {
		t.Fatalf("semgrep state is not in a host-made temp dir: %v", env)
	}
	if _, err := os.Stat(filepath.Dir(settings)); !os.IsNotExist(err) {
		t.Errorf("state dir %q outlived the run", filepath.Dir(settings))
	}
}

func TestSemgrepRuleSourceRefusesRemoteAndEscapingConfigs(t *testing.T) {
	root := workspace(t, "rules/r.yml", "-rf.py")
	tl := newSemgrepScanTool(scannerHost{root: root})
	for _, cfg := range []string{"auto", "https://evil.example/rules.yml", "r/python.x", "../outside.yml"} {
		if _, err := tl.argv("", cfg, ""); err == nil {
			t.Errorf("config %q accepted", cfg)
		}
	}
	if _, err := tl.argv("", "auto", ""); !errors.Is(err, ErrRuleSource) {
		t.Errorf("auto: want ErrRuleSource, got %v", err)
	}
	if _, err := tl.argv("../../etc", "p/default", ""); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("escaping path: want ErrPathOutsideWorkspace, got %v", err)
	}
	if runtime.GOOS != "windows" {
		outside := filepath.Join(testenv.TempDir(t), "secret.txt")
		if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "escape.txt")); err == nil {
			if _, err := tl.argv("escape.txt", "p/default", ""); !errors.Is(err, ErrPathOutsideWorkspace) {
				t.Errorf("escaping symlink: want ErrPathOutsideWorkspace, got %v", err)
			}
		}
	}
	argv, err := tl.argv("-rf.py", "rules/r.yml", "ERROR")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); !strings.HasSuffix(got, "--severity ERROR -- ./-rf.py") || !strings.Contains(got, "--config ./rules/r.yml") {
		t.Errorf("argv = %q", got)
	}
	if _, err := tl.argv("", "", "HIGH"); err == nil {
		t.Error("severity HIGH accepted for semgrep")
	}
}

const trivyFixture = `{"Results":[
 {"Target":"go.sum","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"golang.org/x/net","InstalledVersion":"0.1.0","FixedVersion":"0.23.0","Severity":"HIGH","Title":"HTTP/2 rapid reset"}]},
 {"Target":"main.tf","Misconfigurations":[
   {"ID":"AVD-AWS-0107","Title":"SG allows ingress from 0.0.0.0/0","Severity":"CRITICAL","Message":"open to world","Status":"FAIL","CauseMetadata":{"StartLine":12}},
   {"ID":"AVD-AWS-0001","Title":"passing check","Severity":"LOW","Status":"PASS"}]},
 {"Target":".env","Secrets":[{"RuleID":"aws-access-key-id","Severity":"CRITICAL","Title":"AWS Access Key ID","StartLine":2,"Match":"AKIA****"}]}]}`

func TestTrivyScanDefaultsOfflineAndSkipsPassingChecks(t *testing.T) {
	root := workspace(t, "main.tf")
	argsFile, envFile := fakeScanner(t, "trivy", trivyFixture, 0, "TRIVY_SKIP_DB_UPDATE", "TRIVY_DISABLE_TELEMETRY", "TRIVY_OFFLINE_SCAN")
	out, err := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{}, TrivyEndpoint{}).Execute(context.Background(), json.RawMessage(`{"mode":"misconfig","severity":["HIGH","CRITICAL"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(readLines(t, argsFile), " "); got != "fs --quiet --format json --scanners misconfig --severity HIGH,CRITICAL -- ." {
		t.Errorf("argv = %q", got)
	}
	if got := strings.Join(readLines(t, envFile), ","); got != "TRIVY_SKIP_DB_UPDATE=true,TRIVY_DISABLE_TELEMETRY=true,TRIVY_OFFLINE_SCAN=true" {
		t.Errorf("env = %q", got)
	}
	for _, want := range []string{"3 findings across 3 targets (CRITICAL=2 HIGH=1", "AVD-AWS-0107 main.tf:12", "CVE-2024-0001 go.sum golang.org/x/net@0.1.0 (fixed: 0.23.0)", "aws-access-key-id .env:2"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "AVD-AWS-0001") || strings.Contains(out, "AKIA") {
		t.Errorf("passing check or secret match leaked:\n%s", out)
	}
}

func TestTrivyCacheIsWritableOnlyWhenADownloadIsAsked(t *testing.T) {
	root := workspace(t, "go.mod")
	cache := filepath.Join(testenv.TempDir(t), "trivy-cache")
	tl := newTrivyScanTool(scannerHost{root: root, sb: sandbox.Spec{WriteRoots: []string{root}}}, IntelEndpoint{}, TrivyEndpoint{CacheDir: cache})
	spec, _, err := tl.cacheGrant(false)
	if err != nil || len(spec.WriteRoots) != 1 {
		t.Fatalf("offline scan widened write roots: %v err=%v", spec.WriteRoots, err)
	}
	spec, env, err := tl.cacheGrant(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.WriteRoots) != 2 || spec.WriteRoots[1] != cache || !slices.Contains(env, "TRIVY_CACHE_DIR="+cache) {
		t.Errorf("update_db grant = roots %v env %v, want the cache dir writable & named", spec.WriteRoots, env)
	}
	if len(tl.h.sb.WriteRoots) != 1 {
		t.Errorf("grant mutated the host spec: %v", tl.h.sb.WriteRoots)
	}
	if info, err := os.Stat(cache); err != nil || !info.IsDir() {
		t.Errorf("cache dir not created: %v", err)
	}
	unknown := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{}, TrivyEndpoint{})
	if _, _, err := unknown.cacheGrant(true); !errors.Is(err, ErrTrivyCacheUnknown) {
		t.Errorf("update_db with no cache dir: %v", err)
	}
}

func TestResolveTrivyCacheDirFollowsTrivysDefault(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	if got := ResolveTrivyCacheDir(env(map[string]string{"TRIVY_CACHE_DIR": "/c/t", "HOME": "/h"})); got != "/c/t" {
		t.Errorf("explicit = %q", got)
	}
	if got := ResolveTrivyCacheDir(env(nil)); got != "" {
		t.Errorf("nothing set = %q, want empty", got)
	}
	if runtime.GOOS == "linux" {
		if got := ResolveTrivyCacheDir(env(map[string]string{"HOME": "/h", "XDG_CACHE_HOME": "relative"})); got != "/h/.cache/trivy" {
			t.Errorf("relative XDG = %q", got)
		}
		if got := ResolveTrivyCacheDir(env(map[string]string{"HOME": "/h", "XDG_CACHE_HOME": "/x"})); got != "/x/trivy" {
			t.Errorf("XDG = %q", got)
		}
	}
}

func TestTrivyUnparsableOutputNamesOfflineCause(t *testing.T) {
	root := workspace(t)
	fakeScanner(t, "trivy", "", 1)
	_, err := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{}, TrivyEndpoint{}).Execute(context.Background(), json.RawMessage(`{}`))
	if !errors.Is(err, ErrScannerOutput) || !strings.Contains(err.Error(), "update_db=true") {
		t.Fatalf("err = %v", err)
	}
	_, env := fakeScanner(t, "trivy", `{"components":[{"type":"library","name":"x","version":"1","purl":"pkg:golang/x@1"}]}`, 0, "TRIVY_SKIP_DB_UPDATE")
	out, err := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{}, TrivyEndpoint{CacheDir: filepath.Join(testenv.TempDir(t), "trivy")}).Execute(context.Background(), json.RawMessage(`{"mode":"sbom","update_db":true}`))
	if err != nil || !strings.Contains(out, "1 components") || !strings.Contains(out, "pkg:golang/x@1") {
		t.Fatalf("sbom out=%q err=%v", out, err)
	}
	if got := readLines(t, env); got[0] != "TRIVY_SKIP_DB_UPDATE=" {
		t.Errorf("update_db=true still skipped DB update: %v", got)
	}
}

func TestYaraScanParsesMatchesWithoutMatchedData(t *testing.T) {
	root := workspace(t, "rules.yar", "samples/a.bin")
	stdout := "SuspiciousPE ./samples/a.bin\n0x40:$mz: MZ\n0x80:$secret: hunter2\nWebshell ./samples/b php.txt\n"
	argsFile, _ := fakeScanner(t, "yara", stdout, 0)
	out, err := newYaraScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"rules":"rules.yar","path":"samples","show_strings":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(readLines(t, argsFile), " "); got != "-w -N -r -s ./rules.yar ./samples" {
		t.Errorf("argv = %q", got)
	}
	for _, want := range []string{"2 matches, 2 distinct rules, 2 files", "SuspiciousPE -> ./samples/a.bin [0x40:$mz, 0x80:$secret]", "Webshell -> ./samples/b php.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("matched data leaked:\n%s", out)
	}
	if _, err := newYaraScanTool(scannerHost{root: root}).request("", "", true, false); err == nil {
		t.Error("missing rules accepted")
	}
}

func TestTsharkInspectArgvIsFixedPerModeAndValidatesInput(t *testing.T) {
	root := workspace(t, "cap.pcapng")
	tl := newTsharkInspectTool(scannerHost{root: root})
	argv, err := tl.argv("cap.pcapng", "tls_sni", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv[:3], " "); got != "-n -r ./cap.pcapng" {
		t.Errorf("argv head = %q", got)
	}
	argv, err = tl.argv("cap.pcapng", "fields", "tcp.port == 443", []string{"ip.src", "tls.handshake.extensions_server_name"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); !strings.HasSuffix(got, "-e ip.src -e tls.handshake.extensions_server_name -Y tcp.port == 443") {
		t.Errorf("argv = %q", got)
	}
	bad := []struct {
		mode, filter string
		fields       []string
	}{
		{"protocols", "tcp", nil},
		{"fields", "", []string{"ip.src;rm -rf /"}},
		{"fields", "", []string{"-w"}},
		{"fields", "", nil},
		{"packets", "tcp\n-w out.pcap", nil},
		{"capture", "", nil},
	}
	for _, c := range bad {
		if _, err := tl.argv("cap.pcapng", c.mode, c.filter, c.fields); err == nil {
			t.Errorf("accepted mode=%q filter=%q fields=%v", c.mode, c.filter, c.fields)
		}
	}
}

func TestTsharkInspectHidesPersonalWiresharkConfig(t *testing.T) {
	root := workspace(t, "cap.pcap")
	_, envFile := fakeScanner(t, "tshark", "", 0, "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "WIRESHARK_CONFIG_DIR")
	if _, err := newTsharkInspectTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"cap.pcap","mode":"protocols"}`)); err != nil {
		t.Fatal(err)
	}
	env := readLines(t, envFile)
	home := strings.TrimPrefix(env[0], "HOME=")
	if home == "" || home == os.Getenv("HOME") {
		t.Fatalf("tshark ran with the user's HOME: %v", env)
	}
	for _, kv := range env[1:] {
		if _, v, _ := strings.Cut(kv, "="); v != home {
			t.Errorf("%s does not point at the isolated home %q", kv, home)
		}
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("isolated home %q outlived the run", home)
	}
}

func TestTsharkInspectCapsRows(t *testing.T) {
	root := workspace(t, "cap.pcap")
	fakeScanner(t, "tshark", "a\nb\nc\nd\n", 0)
	out, err := newTsharkInspectTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"cap.pcap","mode":"packets","max_lines":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "a\nb\n... 2 more rows") || strings.Contains(out, "\nc\n") {
		t.Errorf("out:\n%s", out)
	}
}

func TestScannerHostFailureCausesCarryIdentity(t *testing.T) {
	root := workspace(t, "cap.pcap")
	t.Setenv("PATH", testenv.TempDir(t))
	_, err := newTsharkInspectTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"cap.pcap","mode":"protocols"}`))
	if !errors.Is(err, ErrScannerMissing) {
		t.Errorf("missing binary: got %v", err)
	}

	fakeScanner(t, "tshark", "", 0)
	h := scannerHost{root: root, sb: sandbox.Spec{ForbidReadRoots: []string{filepath.Join(root, ".env")}}}
	if _, err := h.run(context.Background(), "tshark", nil, nil, clampTimeout(5, 5, 5)); !sandbox.Available() && !errors.Is(err, ErrScannerUnconfined) {
		t.Errorf("unconfined with forbid roots: got %v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	dir := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "yara"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/bin"+string(os.PathListSeparator)+"/usr/bin")
	_, err = newYaraScanTool(scannerHost{root: workspace(t, "r.yar")}).Execute(context.Background(), json.RawMessage(`{"rules":"r.yar","timeout_sec":1}`))
	if !errors.Is(err, ErrScannerTimeout) {
		t.Errorf("timeout: got %v", err)
	}
}
