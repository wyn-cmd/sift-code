package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/sandbox"
)

func TestSingleSelectAcceptsReadOnlyShapes(t *testing.T) {
	cases := map[string]string{
		"SELECT pid, name FROM processes":                       "SELECT pid, name FROM processes",
		"  select 1 ;;  ":                                       "select 1",
		"-- leading comment\nSELECT 1 /* trailing */":           "SELECT 1",
		"SELECT ';ATTACH DATABASE x' AS s":                      "SELECT ';ATTACH DATABASE x' AS s",
		"SELECT replace(name, 'a', 'b') FROM users":             "SELECT replace(name, 'a', 'b') FROM users",
		"SELECT \"select\", [delete], `drop` FROM t":            "SELECT \"select\", [delete], `drop` FROM t",
		"WITH p AS (SELECT pid FROM processes) SELECT * FROM p": "WITH p AS (SELECT pid FROM processes) SELECT * FROM p",
		"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5), d AS NOT MATERIALIZED (SELECT 2) SELECT * FROM c, d": "",
		"SELECT * FROM (SELECT 1) UNION SELECT 2 ORDER BY 1 LIMIT 3":                                                                   "",
		"SELECT x'00ff', 1.5e-3, .5, 'it''s' WHERE 1 <> 2 AND a || b":                                                                  "",
	}
	for in, want := range cases {
		got, err := singleSelect(in)
		if err != nil {
			t.Errorf("%q rejected: %v", in, err)
			continue
		}
		if want != "" && got != want {
			t.Errorf("%q normalised to %q, want %q", in, got, want)
		}
	}
}

func TestSingleSelectRefusesEverythingElse(t *testing.T) {
	for _, in := range []string{
		"",
		"-- only a comment",
		"SELECT 1; SELECT 2",
		"SELECT 1; ATTACH DATABASE '/tmp/x.db' AS x",
		"ATTACH DATABASE '/tmp/x.db' AS x",
		"PRAGMA table_info(processes)",
		"INSERT INTO t VALUES (1)",
		"DELETE FROM t",
		"CREATE TABLE t(x)",
		"VALUES (1)",
		"WITH x AS (SELECT 1) DELETE FROM t",
		"WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x",
		"WITH x AS SELECT 1",
		"SELECT load_extension('/tmp/evil.so')",
		"SELECT LOAD_EXTENSION ('/tmp/evil.so')",
		"SELECT readfile('/etc/shadow')",
		"SELECT * FROM processes WHERE pid = ?",
		"SELECT * FROM processes WHERE pid = :pid",
		"SELECT 'unterminated",
		"SELECT 1 /* unterminated",
		"SELECT (1",
		"SELECT 1)",
		"SELECT 1 -- ; \n; DROP TABLE t",
		"SELECT 1 \\ 2",
		".tables",
	} {
		if got, err := singleSelect(in); !errors.Is(err, ErrQueryRejected) {
			t.Errorf("%q: got (%q, %v), want ErrQueryRejected", in, got, err)
		}
	}
}

func TestOsqueryArgvDisablesSideEffectsAndWrapsTheCap(t *testing.T) {
	argv, err := osqueryArgv("-- c\nSELECT pid FROM processes;", 50)
	if err != nil {
		t.Fatal(err)
	}
	last := argv[len(argv)-1]
	if !strings.HasPrefix(last, "SELECT * FROM (SELECT pid FROM processes") || !strings.HasSuffix(last, ") LIMIT 51") {
		t.Errorf("query operand = %q", last)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"--json", "--disable_extensions", "--disable_events", "--disable_database", "--disable_carver", "curl,curl_certificate,carves"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv %q missing %q", joined, want)
		}
	}
	for _, a := range argv[:len(argv)-1] {
		if !strings.HasPrefix(a, "--") {
			t.Errorf("non-flag operand before the query: %q", a)
		}
	}
}

const osqueryFixture = `[
  {"pid":"1","name":"systemd","cmdline":"/sbin/init\tsplash"},
  {"pid":"412","name":"sshd","cmdline":null},
  {"pid":"900","name":"nginx","cmdline":"nginx: master\nprocess"}
]`

func TestOsqueryQueryRendersRowsInColumnOrderAndMarksTheCap(t *testing.T) {
	argsFile, _ := fakeScanner(t, "osqueryi", osqueryFixture, 0)
	tl := newOsqueryQueryTool(scannerHost{root: workspace(t)})
	out, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT pid, name, cmdline FROM processes","max_rows":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, argsFile); !strings.HasSuffix(got[len(got)-1], "LIMIT 3") {
		t.Errorf("osqueryi query operand = %q", got[len(got)-1])
	}
	for _, want := range []string{
		"osquery_query: 2 rows (more rows exist; capped at max_rows=2)",
		"pid\tname\tcmdline\n",
		"1\tsystemd\t/sbin/init\\tsplash\n",
		"412\tsshd\t\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "nginx") {
		t.Errorf("row past max_rows rendered:\n%s", out)
	}
}

func TestOsqueryQueryRefusesBeforeLaunching(t *testing.T) {
	argsFile, _ := fakeScanner(t, "osqueryi", "[]", 0)
	tl := newOsqueryQueryTool(scannerHost{root: workspace(t)})
	_, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT 1; ATTACH DATABASE '/tmp/x' AS x"}`))
	if !errors.Is(err, ErrQueryRejected) {
		t.Fatalf("want ErrQueryRejected, got %v", err)
	}
	if _, statErr := os.Stat(argsFile); !os.IsNotExist(statErr) {
		t.Error("osqueryi was launched for a refused query")
	}
}

func TestOsqueryQueryFailureCausesCarryIdentity(t *testing.T) {
	root := workspace(t)
	fakeScanner(t, "osqueryi", "Error: no such table: nope", 1)
	tl := newOsqueryQueryTool(scannerHost{root: root})
	_, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT * FROM nope"}`))
	if !errors.Is(err, ErrScannerOutput) {
		t.Errorf("sql error: want ErrScannerOutput, got %v", err)
	}
	fakeScanner(t, "osqueryi", "not json", 0)
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT 1"}`)); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("garbage stdout: want ErrScannerOutput, got %v", err)
	}
	t.Setenv("PATH", testenv.TempDir(t))
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"query":"SELECT 1"}`)); !errors.Is(err, ErrScannerMissing) {
		t.Errorf("missing binary: want ErrScannerMissing, got %v", err)
	}
}

// The adapter runs under the bash sandbox spec, so a forbid-read root stays unreadable to osqueryi even though its SQL can name any host path.
func TestOsqueryQueryRunsInsideTheSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake osqueryi is a POSIX shell script")
	}
	root := workspace(t)
	secretDir := testenv.TempDir(t)
	secret := filepath.Join(secretDir, "token")
	if err := os.WriteFile(secret, []byte("s3cr3t"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}, ForbidReadRoots: []string{secretDir}}
	if !sandbox.AvailableFor(spec) {
		t.Skip("OS sandbox unavailable on this host")
	}
	bin := testenv.TempDir(t)
	script := fmt.Sprintf("#!/bin/sh\nif cat %q >/dev/null 2>&1; then r=read; else r=denied; fi\nif : > %q 2>/dev/null; then w=wrote; else w=denied; fi\nprintf '[{\"read\":\"%%s\",\"write\":\"%%s\"}]' \"$r\" \"$w\"\n",
		secret, filepath.Join(secretDir, "planted"))
	if err := os.WriteFile(filepath.Join(bin, "osqueryi"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := newOsqueryQueryTool(scannerHost{root: root, sb: spec}).Execute(context.Background(), json.RawMessage(`{"query":"SELECT 1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "read\twrite\ndenied\t") {
		t.Errorf("sandboxed osqueryi reached a forbidden root:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(secretDir, "planted")); err == nil {
		t.Error("sandboxed osqueryi wrote outside its write roots")
	}
}
