//go:build realbin

package sift

// The realbin suite runs each adapter against the real scanner binary rather
// than a fake. scripts/realbin/run.sh builds the pinned image & runs it there;
// SIFT_REALBIN=1 turns a missing binary or sandbox into a failure, not a skip.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

func strict() bool { return os.Getenv("SIFT_REALBIN") == "1" }

func needBin(t *testing.T, bins ...string) {
	t.Helper()
	for _, b := range bins {
		if _, err := exec.LookPath(b); err != nil {
			if strict() {
				t.Fatalf("%s is not on PATH", b)
			}
			t.Skipf("%s is not on PATH", b)
		}
	}
}

// realHost confines like production: the bash sandbox spec with the workspace
// as the only write root & network on, its config default.
func realHost(t *testing.T, root string) scannerHost {
	t.Helper()
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}, Network: true}
	if !sandbox.AvailableFor(spec) {
		if strict() {
			t.Fatal("OS sandbox unavailable")
		}
		spec = sandbox.Spec{}
	}
	return scannerHost{root: root, sb: spec}
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func execTool(t *testing.T, tl interface {
	Execute(context.Context, json.RawMessage) (string, error)
}, args string) string {
	t.Helper()
	out, err := tl.Execute(context.Background(), json.RawMessage(args))
	if err != nil {
		t.Fatalf("%s: %v", args, err)
	}
	t.Logf("%s ->\n%s", args, out)
	return out
}

func wantAll(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("output missing %q:\n%s", w, out)
		}
	}
}

func wantNone(t *testing.T, out string, nots ...string) {
	t.Helper()
	for _, n := range nots {
		if strings.Contains(out, n) {
			t.Errorf("output must not contain %q:\n%s", n, out)
		}
	}
}

const realbinRule = "rule SiftMarker { strings: $m = \"SIFT-REALBIN-MARKER\" condition: $m }\n"

// yaraFixture: two matching files (one nested), plus a symlink to a matching
// file outside the workspace that neither engine may read.
func yaraFixture(t *testing.T) string {
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{
		"rules.yar":          realbinRule,
		"samples/a.txt":      "xx SIFT-REALBIN-MARKER yy",
		"samples/deep/b.txt": "SIFT-REALBIN-MARKER",
		"samples/clean.txt":  "nothing here",
		"bad.yar":            "rule {",
	})
	outside := filepath.Join(testenv.TempDir(t), "outside.txt")
	if err := os.WriteFile(outside, []byte("SIFT-REALBIN-MARKER"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "samples", "link.txt")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRealBinYara(t *testing.T) {
	needBin(t, "yara")
	root := yaraFixture(t)
	tl := newYaraScanTool(realHost(t, root))
	out := execTool(t, tl, `{"rules":"rules.yar","path":"samples","engine":"yara","show_strings":true}`)
	wantAll(t, out, "yara_scan (yara): 2 matches", "SiftMarker -> ./samples/a.txt [0x3:$m]", "./samples/deep/b.txt")
	wantNone(t, out, "link.txt", "SIFT-REALBIN-MARKER")
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"rules":"bad.yar","engine":"yara"}`)); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("broken rules: got %v", err)
	}
}

func TestRealBinYaraX(t *testing.T) {
	needBin(t, "yr")
	root := yaraFixture(t)
	tl := newYaraScanTool(realHost(t, root))
	out := execTool(t, tl, `{"rules":"rules.yar","path":"samples","engine":"yara-x","show_strings":true}`)
	wantAll(t, out, "yara_scan (yara-x): 2 matches", "SiftMarker -> ./samples/a.txt [0x3:$m]", "./samples/deep/b.txt")
	wantNone(t, out, "link.txt", "SIFT-REALBIN-MARKER")
	out = execTool(t, tl, `{"rules":"rules.yar","path":"samples","engine":"yara-x","recursive":false}`)
	wantAll(t, out, "1 matches", "./samples/a.txt")
	_, err := tl.Execute(context.Background(), json.RawMessage(`{"rules":"bad.yar","engine":"yara-x"}`))
	if !errors.Is(err, ErrScannerOutput) || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("broken rules: got %v", err)
	}
}

// writePcap writes a classic Ethernet pcap with one DNS query & one HTTP GET.
func writePcap(t *testing.T, path string) {
	t.Helper()
	ip := func(proto byte, src, dst [4]byte, payload []byte) []byte {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
		copy(h[12:], src[:])
		copy(h[16:], dst[:])
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(h[i:]))
		}
		for sum > 0xffff {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(h[10:], ^uint16(sum))
		return append(h, payload...)
	}
	eth := func(p []byte) []byte {
		return append([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00}, p...)
	}
	dns := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"exfil", "sift-realbin", "example"} {
		dns = append(append(dns, byte(len(label))), label...)
	}
	dns = append(dns, 0, 0, 1, 0, 1)
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], 53000)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(dns)))
	udp = append(udp, dns...)
	httpReq := []byte("GET /sift-path HTTP/1.1\r\nHost: sift.example\r\nUser-Agent: realbin\r\n\r\n")
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 80)
	binary.BigEndian.PutUint32(tcp[4:], 1)
	binary.BigEndian.PutUint32(tcp[8:], 1)
	tcp[12], tcp[13] = 5<<4, 0x18
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	tcp = append(tcp, httpReq...)
	frames := [][]byte{
		eth(ip(17, [4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 53}, udp)),
		eth(ip(6, [4]byte{10, 0, 0, 5}, [4]byte{192, 0, 2, 80}, tcp)),
	}
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint32{0xa1b2c3d4})
	binary.Write(&b, binary.LittleEndian, []uint16{2, 4})
	binary.Write(&b, binary.LittleEndian, []uint32{0, 0, 65535, 1})
	for i, f := range frames {
		binary.Write(&b, binary.LittleEndian, []uint32{uint32(1700000000 + i), 0, uint32(len(f)), uint32(len(f))})
		b.Write(f)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRealBinTshark(t *testing.T) {
	needBin(t, "tshark")
	root := testenv.TempDir(t)
	writePcap(t, filepath.Join(root, "cap.pcap"))

	// A personal Lua plugin & init.lua that announce themselves when loaded.
	home := testenv.TempDir(t)
	writeFiles(t, home, map[string]string{
		".local/lib/wireshark/plugins/marker.lua": "print(\"SIFT_LUA_PLUGIN_RAN\")\n",
		".config/wireshark/init.lua":              "print(\"SIFT_LUA_INIT_RAN\")\n",
	})
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	control, _ := exec.Command("tshark", "-n", "-r", filepath.Join(root, "cap.pcap"), "-q", "-z", "io,phs").CombinedOutput()
	if !strings.Contains(string(control), "SIFT_LUA_PLUGIN_RAN") {
		t.Fatalf("control run did not load the planted plugin, so the test proves nothing:\n%s", control)
	}

	tl := newTsharkInspectTool(realHost(t, root))
	out := execTool(t, tl, `{"path":"cap.pcap","mode":"protocols"}`)
	wantAll(t, out, "Protocol Hierarchy Statistics", "dns", "http")
	wantNone(t, out, "SIFT_LUA_PLUGIN_RAN", "SIFT_LUA_INIT_RAN")
	wantAll(t, execTool(t, tl, `{"path":"cap.pcap","mode":"dns"}`), "exfil.sift-realbin.example")
	wantAll(t, execTool(t, tl, `{"path":"cap.pcap","mode":"http"}`), "sift.example", "GET", "/sift-path", "realbin")
	wantAll(t, execTool(t, tl, `{"path":"cap.pcap","mode":"conversations"}`), "10.0.0.5", "192.0.2.80")
	wantAll(t, execTool(t, tl, `{"path":"cap.pcap","mode":"fields","fields":["ip.src","udp.dstport"],"display_filter":"udp"}`), "ip.src", "10.0.0.5\t53")
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"cap.pcap","mode":"packets","display_filter":"this is not a filter"}`)); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("bad display filter: got %v", err)
	}
}

func TestRealBinSemgrep(t *testing.T) {
	needBin(t, "semgrep")
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{
		".semgrep.yml": "rules:\n- id: sift-no-eval\n  pattern: eval(...)\n  message: eval of untrusted input\n  languages: [python]\n  severity: ERROR\n",
		"app.py":       "import sys\n\nprint(eval(sys.argv[1]))\n",
	})
	out := execTool(t, newSemgrepScanTool(realHost(t, root)), `{"path":"app.py","timeout_sec":600}`)
	wantAll(t, out, "sift-no-eval", "app.py:3")
}

var (
	fakeAWSKey    = "AKIA" + "Z7SIFTREALBIN7Q2" // shape-valid, not a real key
	fakeAWSSecret = "Zy8k1vQ0mXr2Lw5tPq9n" + "Bc3dEf6gHj7kLm1nOp4q"
)

func TestRealBinTrivy(t *testing.T) {
	needBin(t, "trivy")
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{
		"Dockerfile":     "FROM alpine:latest\nRUN apk add curl\n",
		"conf/creds.env": "AWS_ACCESS_KEY_ID=" + fakeAWSKey + "\nAWS_SECRET_ACCESS_KEY=" + fakeAWSSecret + "\n",
		"go.mod":         "module example.com/x\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n",
		"go.sum":         "golang.org/x/text v0.3.0 h1:g61tztE5qeGQ89tm6NTjjM9VPIm088od1l6aSorWRWg=\ngolang.org/x/text v0.3.0/go.mod h1:NqM8EUOU14njkJ3fqMW+pc6Ldnwhi/IjpwHt7yyuwOQ=\n",
	})
	tl := newTrivyScanTool(realHost(t, root), IntelEndpoint{}, TrivyEndpoint{CacheDir: ResolveTrivyCacheDir(os.Getenv)})
	wantAll(t, execTool(t, tl, `{"mode":"misconfig","path":"Dockerfile","timeout_sec":600}`), "DS")
	sec := execTool(t, tl, `{"mode":"secret","path":"conf","timeout_sec":600}`)
	wantAll(t, sec, "aws")
	wantNone(t, sec, fakeAWSKey, fakeAWSSecret)
	wantAll(t, execTool(t, tl, `{"mode":"sbom","path":"go.mod","timeout_sec":600}`), "golang.org/x/text")
	wantAll(t, execTool(t, tl, `{"mode":"vuln","path":".","update_db":true,"timeout_sec":900}`), "CVE-2022-32149", "golang.org/x/text")
}

func TestRealBinGitleaks(t *testing.T) {
	needBin(t, "gitleaks", "git")
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{"deploy.sh": "export AWS_ACCESS_KEY_ID=" + fakeAWSKey + "\n"})
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=sift", "-c", "user.email=leaker@example.invalid", "commit", "-q", "-m", "add deploy"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	tl := newGitleaksScanTool(realHost(t, root))
	git := execTool(t, tl, `{"mode":"git"}`)
	wantAll(t, git, "gitleaks_scan (git): 1 findings", "deploy.sh:1", "commit")
	wantNone(t, git, fakeAWSKey, "leaker@example.invalid")
	dir := execTool(t, tl, `{"mode":"dir"}`)
	wantAll(t, dir, "gitleaks_scan (dir): 1 findings", "deploy.sh")
	wantNone(t, dir, fakeAWSKey)
}

func TestRealBinOsquery(t *testing.T) {
	needBin(t, "osqueryi")
	root := testenv.TempDir(t)
	tl := newOsqueryQueryTool(realHost(t, root))
	wantAll(t, execTool(t, tl, `{"query":"SELECT pid, name FROM processes WHERE pid = 1"}`), "pid", "name")
	wantAll(t, execTool(t, tl, `{"query":"WITH u AS (SELECT username FROM users) SELECT count(*) AS n FROM u"}`), "n")
	for _, q := range []string{"ATTACH DATABASE '/tmp/x' AS x", "SELECT 1; SELECT 2", "SELECT readfile('/etc/passwd')"} {
		b, _ := json.Marshal(map[string]string{"query": q})
		if _, err := tl.Execute(context.Background(), b); !errors.Is(err, ErrQueryRejected) {
			t.Errorf("%q: got %v, want ErrQueryRejected", q, err)
		}
	}
	if out, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT result FROM curl WHERE url = 'http://example.com/'"}`)); err == nil && strings.Contains(out, "html") {
		t.Errorf("the curl table reached the network:\n%s", out)
	}
}

func TestRealBinKubeBench(t *testing.T) {
	needBin(t, "kube-bench")
	root := testenv.TempDir(t)
	out := execTool(t, newKubeBenchTool(realHost(t, root)), `{"targets":["node"],"benchmark":"cis-1.9","max_findings":5}`)
	wantAll(t, out, "kube_bench")
}

func TestRealBinNuclei(t *testing.T) {
	needBin(t, "nuclei")
	target := os.Getenv("SIFT_REALBIN_NUCLEI_TARGET")
	if target == "" {
		if strict() {
			t.Fatal("SIFT_REALBIN_NUCLEI_TARGET is unset; run.sh starts the target container")
		}
		t.Skip("no nuclei target container")
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	root := testenv.TempDir(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) || !sandbox.EgressSupported() {
		if strict() {
			t.Fatal("nuclei needs the egress-confining sandbox")
		}
		t.Skip("egress-confining sandbox unavailable")
	}
	writeFiles(t, root, map[string]string{"tpl/canary.yaml": `id: sift-realbin-canary
info:
  name: sift realbin canary
  author: sift
  severity: medium
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - SIFT-NUCLEI-CANARY
`})
	sockets := testenv.TempDir(t)
	newTool := func(scope []string) *nucleiScanTool {
		return newNucleiScanTool(scannerHost{root: root, sb: spec, eng: testAuthority}, NucleiEndpoint{RateLimit: 20, TemplatesDir: testenv.TempDir(t),
			Scope:        func() []string { return scope },
			ListenSocket: func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }})
	}
	out := execTool(t, newTool([]string{u.Hostname()}), `{"target":"`+target+`","templates_dir":"tpl","timeout_min":5}`)
	wantAll(t, out, "sift-realbin-canary", "medium")
	if _, err := newTool(nil).Execute(context.Background(), json.RawMessage(`{"target":"`+target+`","templates_dir":"tpl"}`)); !errors.Is(err, ErrNucleiApprovalRequired) {
		t.Errorf("out-of-scope target with nobody to ask: got %v", err)
	}
	saved, _ := filepath.Glob(filepath.Join(root, ".sift", "scans", "*"))
	if len(saved) == 0 {
		t.Error("no JSONL saved under .sift/scans")
	}
}

func TestRealBinNmap(t *testing.T) {
	needBin(t, "nmap")
	target := os.Getenv("SIFT_REALBIN_NUCLEI_TARGET")
	if target == "" {
		if strict() {
			t.Fatal("SIFT_REALBIN_NUCLEI_TARGET is unset; run.sh starts the target container")
		}
		t.Skip("no target container")
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	root := testenv.TempDir(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) {
		if strict() {
			t.Fatal("nmap needs the OS sandbox")
		}
		t.Skip("OS sandbox unavailable")
	}
	newTool := func(scope []string) *nmapScanTool {
		return newNmapScanTool(scannerHost{root: root, sb: spec, eng: testAuthority}, NmapEndpoint{RateLimit: 50, DataDir: ResolveNmapDataDir(os.Getenv),
			Scope:       func() []string { return scope },
			HostNetwork: func() bool { return true }})
	}
	args := `{"target":"` + u.Hostname() + `","ports":"` + u.Port() + `,8081","scripts":["http-title"],"service_version":true,"timeout_min":5}`
	out := execTool(t, newTool([]string{u.Hostname()}), args)
	wantAll(t, out, u.Port()+"/tcp open", "http-title: SIFT-NMAP-TITLE", "8081/tcp closed", ".sift/scans/nmap-")
	if _, err := newTool(nil).Execute(context.Background(), json.RawMessage(args)); !errors.Is(err, ErrNmapApprovalRequired) {
		t.Errorf("out-of-scope target with nobody to ask: got %v", err)
	}
	if _, err := newTool([]string{u.Hostname()}).Execute(context.Background(), json.RawMessage(`{"target":"`+u.Hostname()+`","scripts":["http-brute"]}`)); !errors.Is(err, ErrNmapRejected) {
		t.Errorf("a brute script: got %v", err)
	}
}
func TestRealBinSQLMap(t *testing.T) {
	needBin(t, "sqlmap")
	target := os.Getenv("SIFT_REALBIN_NUCLEI_TARGET")
	if target == "" {
		if strict() {
			t.Fatal("SIFT_REALBIN_NUCLEI_TARGET is unset; run.sh starts the target container")
		}
		t.Skip("no target container")
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	root := testenv.TempDir(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) || !sandbox.EgressSupported() {
		if strict() {
			t.Fatal("sqlmap needs the OS sandbox with egress confinement")
		}
		t.Skip("OS sandbox with egress confinement unavailable")
	}
	sockets := testenv.TempDir(t)
	newTool := func(scope []string) *sqliCheckTool {
		return newSqliCheckTool(scannerHost{root: root, sb: spec, eng: testAuthority}, SqliEndpoint{RateLimit: 10, Scope: func() []string { return scope },
			ListenSocket: func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }})
	}
	call := `{"target":"` + strings.TrimRight(target, "/") + `/?id=1","level":1,"risk":1,"technique":"B","timeout_min":5}`
	out := execTool(t, newTool([]string{u.Hostname()}), call)
	wantAll(t, out, "sqli_check on "+u.Hostname(), ".sift/scans/sqli-")
	if _, err := newTool(nil).Execute(context.Background(), json.RawMessage(call)); !errors.Is(err, ErrSqliApprovalRequired) {
		t.Errorf("out-of-scope target with nobody to ask: got %v", err)
	}
	if _, err := newTool([]string{u.Hostname()}).Execute(context.Background(), json.RawMessage(`{"target":"`+strings.TrimRight(target, "/")+`/?id=1","action":"dbs"}`)); !errors.Is(err, ErrSqliApprovalRequired) {
		t.Errorf("in-scope attack with nobody to approve: got %v", err)
	}
}
