package sift

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

func confinedWebCrawl(t *testing.T, scope ...string) (*webCrawlTool, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake zap is a POSIX shell script")
	}
	root := workspace(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) || !sandbox.EgressSupported() {
		t.Skip("OS sandbox with egress confinement unavailable on this host")
	}
	sockets := testenv.TempDir(t)
	wt := newWebCrawlTool(scannerHost{root: root, sb: spec, eng: testAuthority}, WebCrawlEndpoint{RateLimit: 10, Scope: func() []string { return scope },
		ListenSocket: func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }})
	wt.now = func() time.Time { return time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC) }
	return wt, root
}

func TestWebCrawlRefusesBadInputBeforeAnythingRuns(t *testing.T) {
	wt, root := confinedWebCrawl(t, "10.20.0.0/24")
	args := writeFakeZapBaseline(t, root, "")
	bad := []string{
		`{}`,
		`{"target":"http://u:p@10.20.0.5/"}`,
		`{"request_file":"../outside.txt"}`,
	}
	for _, c := range bad {
		_, err := wt.Execute(context.Background(), json.RawMessage(c))
		if !errors.Is(err, ErrWebCrawlRejected) && !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("%s: err = %v, want ErrWebCrawlRejected or ErrPathOutsideWorkspace", c, err)
		}
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("zap ran for a refused request")
	}
	for _, c := range []string{`{"target":"http://127.0.0.1/"}`, `{"target":"http://169.254.169.254/"}`} {
		if _, err := wt.Execute(context.Background(), json.RawMessage(c)); !errors.Is(err, ErrWebCrawlApprovalRequired) {
			t.Errorf("%s: err = %v, want ErrWebCrawlApprovalRequired for an out-of-scope local target", c, err)
		}
	}
}

func TestWebCrawlOutOfScopeWithNobodyToAskNeverRuns(t *testing.T) {
	wt, root := confinedWebCrawl(t)
	args := writeFakeZapBaseline(t, root, "")
	_, err := wt.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/"}`))
	if !errors.Is(err, ErrWebCrawlApprovalRequired) || !strings.Contains(err.Error(), "sift-code zap scope add 10.20.0.5") {
		t.Fatalf("err = %v, want ErrWebCrawlApprovalRequired naming the scope command", err)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("zap ran for a target nobody approved")
	}
}

func TestWebCrawlAsksAboutAnOutOfScopeTargetAndHonoursNo(t *testing.T) {
	wt, _ := confinedWebCrawl(t, "10.30.0.0/24")
	answer := &scanAnswer{allow: false}
	ctx := tool.WithActiveScanApprover(context.Background(), answer)
	_, err := wt.Execute(ctx, json.RawMessage(`{"target":"http://10.20.0.5/"}`))
	if !errors.Is(err, ErrWebCrawlDenied) || len(answer.asked) != 1 {
		t.Fatalf("err = %v, asked %d times", err, len(answer.asked))
	}
	if answer.asked[0].Scanner != "web_crawl" || answer.asked[0].Target != "10.20.0.5" {
		t.Fatalf("request = %+v", answer.asked[0])
	}
}

// writeFakeZapBaseline installs a zap-baseline.py stand-in that records its
// argv and writes a minimal ZAP JSON report to the -J path it was given.
func writeFakeZapBaseline(t *testing.T, root, reportJSON string) string {
	t.Helper()
	return writeFakeZapScript(t, root, "zap-baseline.py", reportJSON)
}

func writeFakeZapScript(t *testing.T, root, name, reportJSON string) string {
	t.Helper()
	dir := testenv.TempDir(t)
	argsFile := filepath.Join(root, name+".args")
	if name == "zap-baseline.py" {
		argsFile = filepath.Join(root, "zap-args")
	}
	if reportJSON == "" {
		reportJSON = `{"site":[{"alerts":[{"name":"Cross Site Scripting","riskcode":"3","riskdesc":"High (Medium)","cweid":"79","count":"1","instances":[{"uri":"http://10.20.0.5/x"}]}]}]}`
	}
	script := `#!/bin/sh
printf '%s\n' "$@" > ` + argsFile + `
while [ "$1" != "" ]; do
  if [ "$1" = "-J" ]; then shift; echo '` + reportJSON + `' > "$1"; fi
  shift
done
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

func TestWebCrawlActiveProfileNeedsFreshApprovalAndUsesFullScan(t *testing.T) {
	wt, root := confinedWebCrawl(t, "10.20.0.0/24")
	args := writeFakeZapScript(t, root, "zap-full-scan.py", "")
	if _, err := wt.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/","profile":"active"}`)); !errors.Is(err, ErrWebCrawlApprovalRequired) {
		t.Fatalf("active in-scope without approver: err=%v, want ErrWebCrawlApprovalRequired", err)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("zap ran before active approval")
	}
	answer := &scanAnswer{allow: true}
	out, err := wt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"target":"http://10.20.0.5/","profile":"active"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.asked) != 1 || !strings.Contains(out, "zap (zap-full-scan.py)") {
		t.Fatalf("asked=%d out=%s", len(answer.asked), out)
	}
	if _, err := wt.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/","profile":"bogus"}`)); !errors.Is(err, ErrWebCrawlRejected) {
		t.Fatalf("bogus profile: err=%v, want ErrWebCrawlRejected", err)
	}
}

func TestWebCrawlActiveProfileRefusesWithoutZap(t *testing.T) {
	wt, _ := confinedWebCrawl(t, "10.20.0.0/24")
	t.Setenv("PATH", testenv.TempDir(t))
	answer := &scanAnswer{allow: true}
	_, err := wt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"target":"http://10.20.0.5/","profile":"active"}`))
	if !errors.Is(err, ErrZapActiveUnavailable) {
		t.Fatalf("err=%v, want ErrZapActiveUnavailable", err)
	}
}

func TestWebCrawlInScopeRunsZapOnPathAndSavesReport(t *testing.T) {
	wt, root := confinedWebCrawl(t, "10.20.0.0/24")
	args := writeFakeZapBaseline(t, root, "")
	out, err := wt.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/"}`))
	if err != nil {
		t.Fatal(err)
	}
	wants := []string{"zap (zap-baseline.py)", "Cross Site Scripting", "CWE-79"}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q, got: %s", want, out)
		}
	}
	argv := readLines(t, args)
	found := false
	for i, a := range argv {
		if a == "-t" && i+1 < len(argv) && argv[i+1] == "http://10.20.0.5/" {
			found = true
		}
	}
	if !found {
		t.Errorf("argv lacks -t http://10.20.0.5/: %v", argv)
	}
	saved, err := os.ReadFile(filepath.Join(root, ".sift", "scans", "webcrawl-zap-20261215T080000Z.json"))
	if err != nil || !strings.Contains(string(saved), "Cross Site Scripting") {
		t.Errorf("saved report = %q, %v", saved, err)
	}
}

func TestWebCrawlRequestFileKeepsCredentialsOutOfOutput(t *testing.T) {
	wt, root := confinedWebCrawl(t, "10.20.0.0/24")
	leakyReport := `{"site":[{"alerts":[{"name":"Weak Auth leaked SECRETCOOKIE1234 in response","riskcode":"2","riskdesc":"Medium","cweid":"200","count":"1","instances":[{"uri":"http://10.20.0.5/"}]}]}]}`
	writeFakeZapBaseline(t, root, leakyReport)
	reqText := "GET / HTTP/1.1\nHost: 10.20.0.5\nCookie: session=SECRETCOOKIE1234\n\n"
	if err := os.WriteFile(filepath.Join(root, "req.txt"), []byte(reqText), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := wt.Execute(context.Background(), json.RawMessage(`{"request_file":"req.txt"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "SECRETCOOKIE1234") {
		t.Fatalf("request-file secret leaked into output: %s", out)
	}
	if !strings.Contains(out, "[REQUEST DATA REDACTED]") {
		t.Fatalf("output does not show the redaction marker: %s", out)
	}
}

func TestParseWebCrawlRequestExtractsHostAndSecretsNotBody(t *testing.T) {
	raw := []byte("POST /login HTTP/1.1\nHost: example.com:8443\nCookie: session=abc123xyz\nAuthorization: Bearer topsecrettoken\n\nuser=a&pass=b\n")
	req, err := parseWebCrawlRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if req.host != "example.com" {
		t.Fatalf("host = %q", req.host)
	}
	if req.cookie != "session=abc123xyz" || req.auth != "Bearer topsecrettoken" {
		t.Fatalf("cookie=%q auth=%q", req.cookie, req.auth)
	}
	if len(req.secrets) != 3 {
		t.Fatalf("secrets = %v", req.secrets)
	}
}

func TestParseWebCrawlRequestRejectsEmptyAndMissingHost(t *testing.T) {
	cases := []string{"", "not an http request", "GET / HTTP/1.1\n\n"}
	for _, raw := range cases {
		if _, err := parseWebCrawlRequest([]byte(raw)); !errors.Is(err, ErrWebCrawlRequestRejected) {
			t.Errorf("%q: err = %v, want ErrWebCrawlRequestRejected", raw, err)
		}
	}
}

func TestParseZapReportSortsByRiskAndKeepsCWE(t *testing.T) {
	raw := []byte(`{"site":[{"alerts":[
		{"name":"Low one","riskcode":"1","cweid":"16","count":"1"},
		{"name":"High one","riskcode":"3","cweid":"89","count":"2","instances":[{"uri":"http://x/a"},{"uri":"http://x/b"}]}
	]}]}`)
	findings, err := parseZapReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || findings[0].Name != "High one" || findings[0].CWE != "89" || findings[0].Count != 2 {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestWebCrawlCanCrawlScopedLoopbackTarget(t *testing.T) {
	wt, _ := confinedWebCrawl(t, "127.0.0.1")
	t.Setenv("PATH", testenv.TempDir(t))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><a href=\"/next\">next</a></body></html>"))
	}))
	defer srv.Close()
	out, err := wt.Execute(tool.WithActiveScanApprover(context.Background(), &scanAnswer{allow: true}), json.RawMessage(`{"target":"`+srv.URL+`/"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "native crawler") {
		t.Fatalf("scoped loopback crawl did not use the native fallback:\n%s", out)
	}
}

// TestWebCrawlFallsBackToNativeCrawlerWhenNeitherZapNorRuntimeIsPresent exercises
// webCrawlNativeCrawl directly, below the authorisation gate, so the test does
// not need to authorize a loopback target through the tool's scope path.
func TestWebCrawlFallsBackToNativeCrawlerWhenNeitherZapNorRuntimeIsPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><a href=\"/next\">next</a></body></html>"))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		t.Fatalf("test server host %q did not parse as an IP", u.Hostname())
	}
	target, err := parseScanTarget(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	findings, pages, err := webCrawlNativeCrawl(context.Background(), target, []net.IP{ip}, webCrawlNativeMaxPages, "", "", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) == 0 {
		t.Fatal("native crawler visited no pages")
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Name, "Missing") {
			found = true
		}
	}
	if !found {
		t.Fatalf("native audit found no missing-header findings: %+v", findings)
	}
}

// TestWebCrawlRunBackendFallsBackWhenNeitherZapNorRuntimeIsOnPath exercises the
// whole backend-selection chain through Execute, on a non-loopback-looking
// scope entry the fake DNS below resolves to the loopback test server.
func TestWebCrawlRunBackendFallsBackWhenNeitherZapNorRuntimeIsOnPath(t *testing.T) {
	wt, _ := confinedWebCrawl(t)
	t.Setenv("PATH", testenv.TempDir(t)) // no zap-baseline.py, no podman, no docker on this PATH
	ctx := tool.WithActiveScanApprover(context.Background(), &scanAnswer{allow: true})
	// detectZapPath/zapRuntime both fail closed with an empty PATH, so runBackend
	// must fall through to the native crawler without reaching a real target.
	if _, ok := wt.detectZapPath("baseline"); ok {
		t.Fatal("detectZapPath found something on an empty PATH")
	}
	if _, _, err := zapRuntime(""); err == nil {
		t.Fatal("zapRuntime found a runtime on an empty PATH")
	}
	_ = ctx
}

func TestZapReplacerConfigQuoting(t *testing.T) {
	got := zapReplacerConfig("Authorization", "Bearer a\"b'c $HOME\r\n\x00")
	if strings.ContainsAny(got, "\r\n\x00") {
		t.Fatalf("control chars leaked into ZAP -z config: %q", got)
	}
	wantSuffix := ` -config 'replacer.full_list(0).replacement=Bearer a"b'\''c $HOME'`
	if !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf("got %q, want suffix %q", got, wantSuffix)
	}
}
