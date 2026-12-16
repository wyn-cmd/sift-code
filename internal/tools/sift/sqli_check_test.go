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

func confinedSqli(t *testing.T, scope ...string) (*sqliCheckTool, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake sqlmap is a POSIX shell script")
	}
	root := workspace(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) || !sandbox.EgressSupported() {
		t.Skip("OS sandbox with egress confinement unavailable on this host")
	}
	sockets := testenv.TempDir(t)
	st := newSqliCheckTool(scannerHost{root: root, sb: spec, eng: testAuthority}, SqliEndpoint{RateLimit: 10, Scope: func() []string { return scope },
		ListenSocket: func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }})
	st.now = func() time.Time { return time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC) }
	return st, root
}

func writeFakeSqli(t *testing.T, root, out, extra string) string {
	t.Helper()
	dir := testenv.TempDir(t)
	argsFile := filepath.Join(root, "sqli-args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n" + extra + "\ncat <<'OUT'\n" + out + "\nOUT\n"
	if err := os.WriteFile(filepath.Join(dir, "sqlmap"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

func TestSqliRefusesBadInputBeforeAnythingRuns(t *testing.T) {
	st, root := confinedSqli(t, "10.20.0.0/24")
	args := writeFakeSqli(t, root, "[INFO] no", "")
	for _, c := range []string{
		`{}`,
		`{"target":"10.20.0.5"}`,
		`{"target":"http://u:p@10.20.0.5/"}`,
		`{"target":"http://10.20.0.5/","action":"everything"}`,
		`{"target":"http://10.20.0.5/","level":9}`,
		`{"target":"http://10.20.0.5/","risk":4}`,
		`{"target":"http://10.20.0.5/","technique":"X"}`,
		`{"target":"http://10.20.0.5/","technique":"BB"}`,
		`{"target":"http://10.20.0.5/","dbms":"oracle9"}`,
		`{"target":"http://10.20.0.5/","action":"sql_query"}`,
		`{"target":"http://10.20.0.5/","action":"os_command"}`,
		`{"target":"http://10.20.0.5/","action":"file_read"}`,
		`{"target":"http://10.20.0.5/","action":"file_write","file_dest":"/tmp/x"}`,
		`{"target":"http://10.20.0.5/","action":"file_write","file_write":"../outside","file_dest":"/tmp/x"}`,
		`{"request_file":"../outside.txt"}`,
	} {
		if _, err := st.Execute(context.Background(), json.RawMessage(c)); !errors.Is(err, ErrSqliRejected) && !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("%s: err = %v, want ErrSqliRejected or ErrPathOutsideWorkspace", c, err)
		}
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("sqlmap ran for a refused request")
	}
	for _, c := range []string{`{"target":"http://127.0.0.1/"}`, `{"target":"http://169.254.169.254/"}`} {
		if _, err := st.Execute(context.Background(), json.RawMessage(c)); !errors.Is(err, ErrSqliApprovalRequired) {
			t.Errorf("%s: err = %v, want ErrSqliApprovalRequired for an out-of-scope local target", c, err)
		}
	}
}

func TestSqliOutOfScopeWithNobodyToAskNeverRuns(t *testing.T) {
	st, root := confinedSqli(t)
	args := writeFakeSqli(t, root, "[INFO] no", "")
	_, err := st.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/?id=1"}`))
	if !errors.Is(err, ErrSqliApprovalRequired) || !strings.Contains(err.Error(), "sift-code sqli scope add 10.20.0.5") {
		t.Fatalf("err = %v, want ErrSqliApprovalRequired naming the scope command", err)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("sqlmap ran for a target nobody approved")
	}
}

func TestSqliAsksAboutAnOutOfScopeTargetAndHonoursNo(t *testing.T) {
	st, root := confinedSqli(t, "10.30.0.0/24")
	args := writeFakeSqli(t, root, "[INFO] no", "")
	answer := &scanAnswer{allow: false}
	ctx := tool.WithActiveScanApprover(context.Background(), answer)
	_, err := st.Execute(ctx, json.RawMessage(`{"target":"http://10.20.0.5/search?id=1"}`))
	if !errors.Is(err, ErrSqliDenied) || len(answer.asked) != 1 {
		t.Fatalf("err = %v, asked %d times", err, len(answer.asked))
	}
	got := answer.asked[0]
	if got.Scanner != "sqli_check" || got.Target != "10.20.0.5" || got.RateLimit != 10 || !strings.Contains(got.Profile, "detection") {
		t.Fatalf("request = %+v", got)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("sqlmap ran for a declined target")
	}
}

func TestSqliInScopeDetectionRunsAndSavesOutput(t *testing.T) {
	st, root := confinedSqli(t, "10.20.0.0/24")
	args := writeFakeSqli(t, root, "[INFO] GET parameter 'id' is 'MySQL >= 5.0' injectable\n[INFO] sqlmap identified the following injection point(s)", "")
	out, err := st.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/search?id=1"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sqli_check on 10.20.0.5 (10.20.0.5): detection", "MySQL >= 5.0", ".sift/scans/sqli-20261215T080000Z.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	argv := readLines(t, args)
	for _, want := range []string{"-u", "http://10.20.0.5/search?id=1", "--batch", "--disable-coloring", "--level", "1", "--risk", "1", "--technique", "BEUSTQ", "--threads", "1", "--delay", "0.100", "--proxy"} {
		if !slices.Contains(argv, want) && !strings.Contains(strings.Join(argv, " "), want) {
			t.Errorf("argv lacks %q: %v", want, argv)
		}
	}
	if saved, err := os.ReadFile(filepath.Join(root, ".sift", "scans", "sqli-20261215T080000Z.txt")); err != nil || !strings.Contains(string(saved), "MySQL >= 5.0") {
		t.Errorf("saved output = %q, %v", saved, err)
	}
	ledger, err := os.ReadFile(filepath.Join(root, ".sift", "engagement", "ledger.jsonl"))
	if err != nil || !strings.Contains(string(ledger), `"artifact":".sift/scans/sqli-20261215T080000Z.txt"`) {
		t.Errorf("ledger lacks saved artifact: %v\n%s", err, ledger)
	}
}

func TestSqliAttackActionNeedsApprovalEvenInScope(t *testing.T) {
	st, root := confinedSqli(t, "10.20.0.0/24")
	args := writeFakeSqli(t, root, "[INFO] available databases [2]:\n[*] app\n[*] users", "")
	call := json.RawMessage(`{"target":"http://10.20.0.5/search?id=1","action":"dbs"}`)
	if _, err := st.Execute(context.Background(), call); !errors.Is(err, ErrSqliApprovalRequired) || !strings.Contains(err.Error(), "in scope") {
		t.Fatalf("in-scope attack with no approver: err = %v", err)
	}
	deny := &scanAnswer{allow: false}
	if _, err := st.Execute(tool.WithActiveScanApprover(context.Background(), deny), call); !errors.Is(err, ErrSqliDenied) || len(deny.asked) != 1 || deny.asked[0].Action != "database enumeration" {
		t.Fatalf("denied attack: err = %v, asked = %+v", err, deny.asked)
	}
	if _, statErr := os.Stat(args); statErr == nil {
		t.Fatal("sqlmap ran for an unapproved attack")
	}
	allow := &scanAnswer{allow: true}
	out, err := st.Execute(tool.WithActiveScanApprover(context.Background(), allow), call)
	if err != nil || len(allow.asked) != 1 {
		t.Fatalf("approved attack: err = %v, asked = %d", err, len(allow.asked))
	}
	if !strings.Contains(out, "database enumeration") || !slices.Contains(readLines(t, args), "--dbs") {
		t.Errorf("attack output/argv did not use --dbs:\n%s\n%v", out, readLines(t, args))
	}
}

func TestSqliRequestFileKeepsSecretsOutOfOutput(t *testing.T) {
	st, root := confinedSqli(t, "10.20.0.0/24")
	if err := os.WriteFile(filepath.Join(root, "req.txt"), []byte("GET /search?id=1 HTTP/1.1\r\nHost: 10.20.0.5\r\nCookie: session=supersecret123; csrf=csrfvalue999\r\nAuthorization: Bearer secret-token-98765\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&password=hunter2pass"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := strings.Join([]string{
		"[INFO] injected Cookie: session=supersecret123; csrf=csrfvalue999",
		"[INFO] header Authorization: Bearer secret-token-98765",
		"[INFO] body user=alice&password=hunter2pass",
		"[INFO] parameter 'id' is injectable",
	}, "\n")
	args := writeFakeSqli(t, root, out, "")
	got, err := st.Execute(context.Background(), json.RawMessage(`{"request_file":"req.txt"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"supersecret123", "csrfvalue999", "secret-token-98765", "hunter2pass"} {
		if strings.Contains(got, secret) {
			t.Errorf("request secret %q reached the output:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "[REQUEST DATA REDACTED]") || !strings.Contains(got, "parameter 'id' is injectable") {
		t.Errorf("output was not sanitized as expected:\n%s", got)
	}
	argv := readLines(t, args)
	i := slices.Index(argv, "-r")
	if i < 0 || i+1 >= len(argv) || argv[i+1] != "./req.txt" || slices.Contains(argv, "-u") {
		t.Errorf("request file argv = %v", argv)
	}
	saved, err := os.ReadFile(filepath.Join(root, ".sift", "scans", "sqli-20261215T080000Z.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "supersecret123") || strings.Contains(string(saved), "hunter2pass") {
		t.Errorf("saved artifact kept request secrets:\n%s", saved)
	}
	if _, err := st.Execute(context.Background(), json.RawMessage(`{"request_file":"req.txt","target":"http://10.20.0.9/"}`)); !errors.Is(err, ErrSqliRejected) {
		t.Errorf("mismatched target host: err = %v, want ErrSqliRejected", err)
	}
}

func TestSqliPlanMapsTypedActionsToFlags(t *testing.T) {
	root := workspace(t, "payload.txt")
	h := scannerHost{root: root}
	for _, c := range []struct {
		args  sqliArgs
		flags []string
		label string
	}{
		{sqliArgs{Action: "sql_query", SQLQuery: "SELECT 1", Database: "app", Table: "users", Columns: "id,pass"},
			[]string{"--sql-query", "SELECT 1", "-D", "app", "-T", "users", "-C", "id,pass"}, "SQL query"},
		{sqliArgs{Action: "os_command", OSCommand: "id", DBMS: "mysql", Technique: "b", Level: 2, Risk: 3},
			[]string{"--dbms", "MySQL", "--os-cmd", "id"}, "OS command"},
		{sqliArgs{Action: "file_read", FileRead: "/etc/passwd"}, []string{"--file-read", "/etc/passwd"}, "remote file read"},
		{sqliArgs{Action: "file_write", FileWrite: "payload.txt", FileDest: "/tmp/x"},
			[]string{"--file-write", "./payload.txt", "--file-dest", "/tmp/x"}, "remote file write"},
		{sqliArgs{Action: "dump_all"}, []string{"--dump-all"}, "all database dump"},
	} {
		p, err := c.args.plan(h)
		if err != nil {
			t.Fatalf("%+v: %v", c.args, err)
		}
		if p.label != c.label || !slices.Equal(p.flags, c.flags) || !p.attack {
			t.Errorf("%+v: plan = %+v, want label %q flags %v", c.args, p, c.label, c.flags)
		}
	}
	if p, err := (sqliArgs{Action: "detect"}).plan(h); err != nil || p.attack || p.label != "detection" || p.level != 1 || p.risk != 1 || p.technique != "BEUSTQ" {
		t.Errorf("default plan = %+v, %v", p, err)
	}
}

func TestSqliRefusesToRunUnconfined(t *testing.T) {
	st := newSqliCheckTool(scannerHost{root: workspace(t), sb: sandbox.Spec{Mode: "off"}, eng: testAuthority}, SqliEndpoint{Scope: func() []string { return []string{"10.20.0.0/24"} }})
	if _, err := st.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/"}`)); !errors.Is(err, ErrSqliUnconfined) {
		t.Fatalf("err = %v, want ErrSqliUnconfined", err)
	}
}

func TestSqliRunIsConfinedToTheApprovedTarget(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is not installed")
	}
	st, root := confinedSqli(t, "10.20.0.0/24")
	probeFile := filepath.Join(root, "probe")
	extra := fmt.Sprintf(`if %s -s -m 3 --noproxy '*' -o /dev/null http://1.1.1.1/ 2>/dev/null; then d=open; else d=blocked; fi
code=$(%s -s -m 5 -o /dev/null -w '%%{http_code}' http://example.org/ 2>/dev/null)
echo "direct=$d proxied-other=$code" > %s`, curl, curl, probeFile)
	writeFakeSqli(t, root, "[INFO] testing\n[*] parameter 'id' appears to be injectable", extra)
	out, err := st.Execute(context.Background(), json.RawMessage(`{"target":"http://10.20.0.5/?id=1"}`))
	if err != nil {
		t.Fatal(err)
	}
	probe, _ := os.ReadFile(probeFile)
	if !strings.Contains(string(probe), "direct=blocked") || strings.Contains(string(probe), "proxied-other=200") {
		t.Fatalf("the test reached beyond its target: %s", probe)
	}
	if !strings.Contains(out, "scope proxy refused: example.org") {
		t.Errorf("the refusal did not reach the model:\n%s", out)
	}
}
