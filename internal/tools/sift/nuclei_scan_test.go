package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

type scanAnswer struct {
	allow bool
	asked []tool.ActiveScanRequest
}

func (a *scanAnswer) ApproveActiveScan(_ context.Context, req tool.ActiveScanRequest) (bool, error) {
	a.asked = append(a.asked, req)
	return a.allow, nil
}

// confinedNuclei is a nuclei_scan whose sandbox can confine egress, or a skip.
func confinedNuclei(t *testing.T, scope ...string) (*nucleiScanTool, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake nuclei is a POSIX shell script")
	}
	root := workspace(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) || !sandbox.EgressSupported() {
		t.Skip("OS sandbox with egress confinement unavailable on this host")
	}
	sockets := testenv.TempDir(t)
	nt := newNucleiScanTool(scannerHost{root: root, sb: spec, eng: testAuthority}, NucleiEndpoint{RateLimit: 20, TemplatesDir: testenv.TempDir(t), Scope: func() []string { return scope },
		ListenSocket: func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }})
	nt.now = func() time.Time { return time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC) }
	return nt, root
}

func TestNucleiOutOfScopeWithNobodyToAskNeverRuns(t *testing.T) {
	nt, _ := confinedNuclei(t)
	args, _ := fakeScanner(t, "nuclei", "", 0)
	_, err := nt.Execute(context.Background(), json.RawMessage(`{"target":"https://10.20.0.5"}`))
	if !errors.Is(err, ErrNucleiApprovalRequired) || !strings.Contains(err.Error(), "sift-code nuclei scope add 10.20.0.5") {
		t.Fatalf("err = %v, want ErrNucleiApprovalRequired naming the scope command", err)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("nuclei ran for a target nobody approved")
	}
}

func TestNucleiAsksAboutAnOutOfScopeTargetAndHonoursNo(t *testing.T) {
	nt, _ := confinedNuclei(t, "10.30.0.0/24")
	args, _ := fakeScanner(t, "nuclei", "", 0)
	answer := &scanAnswer{allow: false}
	ctx := tool.WithActiveScanApprover(context.Background(), answer)
	_, err := nt.Execute(ctx, json.RawMessage(`{"target":"10.20.0.5:8443","profile":"cves"}`))
	if !errors.Is(err, ErrNucleiDenied) {
		t.Fatalf("err = %v, want ErrNucleiDenied", err)
	}
	if len(answer.asked) != 1 {
		t.Fatalf("asked %d times", len(answer.asked))
	}
	got := answer.asked[0]
	if got.Target != "10.20.0.5" || !slices.Equal(got.Addresses, []string{"10.20.0.5"}) || got.Profile != "cves" || got.RateLimit != 20 {
		t.Fatalf("request = %+v", got)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("nuclei ran for a declined target")
	}
}

func TestNucleiRefusesBadInputBeforeAnythingRuns(t *testing.T) {
	nt, _ := confinedNuclei(t, "10.20.0.0/24")
	for _, c := range []struct {
		args string
		want error
	}{
		{`{"target":"10.20.0.5","profile":"everything"}`, ErrNucleiRejected},
		{`{"target":"10.20.0.5","templates_dir":"../../etc"}`, ErrPathOutsideWorkspace},
		{`{"target":"10.20.0.0/24"}`, ErrNucleiRejected},
		{`{"target":"http://127.0.0.1:8080"}`, ErrNucleiApprovalRequired},
		{`{"target":"http://169.254.169.254/latest/meta-data"}`, ErrNucleiApprovalRequired},
	} {
		if _, err := nt.Execute(context.Background(), json.RawMessage(c.args)); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.args, err, c.want)
		}
	}
	nt.ep.TemplatesDir = filepath.Join(testenv.TempDir(t), "missing")
	if _, err := nt.Execute(context.Background(), json.RawMessage(`{"target":"10.20.0.5"}`)); !errors.Is(err, ErrNucleiNoTemplates) {
		t.Errorf("missing templates: err = %v", err)
	}
}

func TestNucleiRefusesToRunUnconfined(t *testing.T) {
	nt := newNucleiScanTool(scannerHost{root: workspace(t), sb: sandbox.Spec{Mode: "off"}, eng: testAuthority}, NucleiEndpoint{TemplatesDir: testenv.TempDir(t), Scope: func() []string { return []string{"10.20.0.0/24"} }})
	if _, err := nt.Execute(context.Background(), json.RawMessage(`{"target":"10.20.0.5"}`)); !errors.Is(err, ErrNucleiUnconfined) {
		t.Fatalf("err = %v, want ErrNucleiUnconfined", err)
	}
}

func TestResolveNucleiTemplatesDir(t *testing.T) {
	env := map[string]string{"HOME": "/home/u"}
	get := func(k string) string { return env[k] }
	if got := ResolveNucleiTemplatesDir(get); got != filepath.Join("/home/u", "nuclei-templates") {
		t.Errorf("home default = %q", got)
	}
	env["NUCLEI_TEMPLATES_DIR"] = "/opt/tpl"
	if got := ResolveNucleiTemplatesDir(get); got != "/opt/tpl" {
		t.Errorf("explicit = %q", got)
	}
	if got := ResolveNucleiTemplatesDir(func(string) string { return "" }); got != "" {
		t.Errorf("nothing known = %q", got)
	}
}

func TestParseNucleiFindingsDedupesAndRanks(t *testing.T) {
	out := strings.Join([]string{
		`{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"matched-at":"https://t/","matcher-name":"nginx"}`,
		`{"template-id":"CVE-2024-1","info":{"name":"RCE","severity":"critical"},"matched-at":"https://t/x"}`,
		`{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"matched-at":"https://t/","matcher-name":"nginx"}`,
		`not json`,
		`{"template-id":"exposed-env","info":{"name":"Env","severity":"high"},"host":"https://t","extracted-results":["APP_KEY"]}`,
	}, "\n")
	got := parseNucleiFindings([]byte(out))
	ids := make([]string, len(got))
	for i, f := range got {
		ids[i] = f.TemplateID
	}
	if !slices.Equal(ids, []string{"CVE-2024-1", "exposed-env", "tech-detect"}) {
		t.Fatalf("findings = %v", ids)
	}
	if got[1].MatchedAt != "https://t" {
		t.Errorf("a finding without matched-at lost its host: %+v", got[1])
	}
}

// The scan runs in the sandbox with its network routed through a proxy that
// admits only the approved target: a direct connection has no route, and the
// proxy refuses every other host and says so.
func TestNucleiScanIsConfinedToTheApprovedTarget(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is not installed")
	}
	nt, root := confinedNuclei(t, "10.20.0.0/24")
	dir := testenv.TempDir(t)
	argsFile, probeFile := filepath.Join(root, "args"), filepath.Join(root, "probe")
	finding := `{"template-id":"exposed-panel","info":{"name":"Admin panel","severity":"medium"},"matched-at":"http://10.20.0.5/admin"}`
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %q
if %s -s -m 3 --noproxy '*' -o /dev/null http://1.1.1.1/ 2>/dev/null; then d=open; else d=blocked; fi
code=$(%s -s -m 5 -o /dev/null -w '%%{http_code}' http://example.org/ 2>/dev/null)
echo "direct=$d proxied-other=$code" > %q
echo '%s'
`, argsFile, curl, curl, probeFile, finding)
	if err := os.WriteFile(filepath.Join(dir, "nuclei"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := nt.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5"}`))
	if err != nil {
		t.Fatal(err)
	}
	probe, _ := os.ReadFile(probeFile)
	if !strings.Contains(string(probe), "direct=blocked") || strings.Contains(string(probe), "proxied-other=200") {
		t.Fatalf("the scan reached beyond its target: %s", probe)
	}
	if !strings.Contains(out, "scope proxy refused: example.org") {
		t.Errorf("the refusal did not reach the model:\n%s", out)
	}
	if !strings.Contains(out, "1. [medium] exposed-panel") || !strings.Contains(out, ".sift/scans/nuclei-20261212T080000Z.jsonl") {
		t.Errorf("findings were not rendered:\n%s", out)
	}
	if saved, err := os.ReadFile(filepath.Join(root, ".sift", "scans", "nuclei-20261212T080000Z.jsonl")); err != nil || !strings.Contains(string(saved), "exposed-panel") {
		t.Errorf("results file = %q, %v", saved, err)
	}
	argv := readLines(t, argsFile)
	for _, want := range []string{"-duc", "-ni", "-dr", "-or", "-jsonl", "http://10.20.0.5"} {
		if !slices.Contains(argv, want) {
			t.Errorf("argv lacks %s: %v", want, argv)
		}
	}
	for flag, want := range map[string]string{"-pt": "http", "-etags": nucleiExcludedTags, "-rl": "20", "-tags": "tech,exposure,misconfig"} {
		if i := slices.Index(argv, flag); i < 0 || i+1 >= len(argv) || argv[i+1] != want {
			t.Errorf("argv %s = %v, want %s", flag, argv, want)
		}
	}
}
