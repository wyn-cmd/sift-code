package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// fakeScannerExit is fakeScanner with a stderr line & any exit code.
func fakeScannerExit(t *testing.T, bin, stdout, stderr string, code int) (argsFile string) {
	t.Helper()
	dir := testenv.TempDir(t)
	argsFile = filepath.Join(dir, "args")
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\ncat " + filepath.Join(dir, "out") + "\necho '" + stderr + "' >&2\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(dir, bin), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

const osvFixture = `{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/text","version":"0.3.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2020-0015","summary":"Infinite loop when decoding some inputs in golang.org/x/text","aliases":["CVE-2020-14040","GHSA-5rcv-m4m3-hfh7"],"affected":[{"package":{"name":"golang.org/x/text"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.3.3"}]}]}]},{"id":"GO-2022-1059","summary":"Denial of service via crafted Accept-Language header in golang.org/x/text/language","aliases":["CVE-2022-32149","GHSA-69ch-w2m2-3vjp"],"affected":[{"package":{"name":"golang.org/x/text"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.3.8"}]}]}]}],"groups":[{"ids":["GO-2020-0015","GHSA-5rcv-m4m3-hfh7"],"aliases":["CVE-2020-14040","GHSA-5rcv-m4m3-hfh7","GO-2020-0015"],"max_severity":"7.5"},{"ids":["GO-2022-1059","GHSA-69ch-w2m2-3vjp"],"aliases":["CVE-2022-32149","GHSA-69ch-w2m2-3vjp","GO-2022-1059"],"max_severity":"7.5"}]}]}]}`

const checkovFixture = `[{"check_type":"dockerfile","results":{"failed_checks":[{"check_id":"CKV_DOCKER_7","check_name":"Ensure the base image uses a non latest version tag","file_path":"/Dockerfile","file_line_range":[1,1],"resource":"/Dockerfile.FROM","severity":null},{"check_id":"CKV_DOCKER_3","check_name":"Ensure that a user for the container has been created","file_path":"/Dockerfile","file_line_range":[1,2],"resource":"/Dockerfile.","severity":null}]},"summary":{"passed":20,"failed":3,"skipped":0,"parsing_errors":0,"resource_count":1,"checkov_version":"3.4.15"}},{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_24","check_name":"Ensure no security groups allow ingress from 0.0.0.0:0 to port 22","file_path":"/main.tf","file_line_range":[5,13],"resource":"aws_security_group.sg","severity":null},{"check_id":"CKV_AWS_23","check_name":"Ensure every security group and rule has a description","file_path":"/main.tf","file_line_range":[5,13],"resource":"aws_security_group.sg","severity":null}]},"summary":{"passed":7,"failed":11,"skipped":0,"parsing_errors":0,"resource_count":2,"checkov_version":"3.4.15"}}]`

func TestOSVScanRunsOfflineWithoutResolutionAndNamesTheFix(t *testing.T) {
	root := workspace(t, "go.mod")
	argsFile := fakeScannerExit(t, "osv-scanner", osvFixture, "", 1)
	out, err := newOSVScanTool(scannerHost{root: root}, IntelEndpoint{}, OSVEndpoint{}).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"scan source --format json --no-resolve --no-call-analysis go", "--offline -r ."} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q missing %q", args, want)
		}
	}
	if strings.Contains(args, "download-offline-databases") {
		t.Errorf("an offline scan must not download: %q", args)
	}
	for _, want := range []string{"2 vulnerabilities in 1 packages across 1 sources (CRITICAL=0 HIGH=2", "CVE-2020-14040 go.mod golang.org/x/text@0.3.0 (fixed: 0.3.3)", "CVE-2022-32149 go.mod golang.org/x/text@0.3.0 (fixed: 0.3.8)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestOSVScanScansOneLockfileAndRefusesAnEscape(t *testing.T) {
	root := workspace(t, "app/go.mod")
	argsFile := fakeScannerExit(t, "osv-scanner", osvFixture, "", 1)
	tl := newOSVScanTool(scannerHost{root: root}, IntelEndpoint{}, OSVEndpoint{})
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"app/go.mod"}`)); err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(readLines(t, argsFile), " "); !strings.Contains(args, "-L ./app/go.mod") {
		t.Errorf("a lockfile needs -L: %q", args)
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"../outside"}`)); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("err = %v", err)
	}
}

func TestOSVScanUpdateDBDownloadsOnlyWhenAskedAndNeedsACacheDir(t *testing.T) {
	root := workspace(t, "go.mod")
	argsFile := fakeScannerExit(t, "osv-scanner", osvFixture, "", 1)
	if _, err := newOSVScanTool(scannerHost{root: root}, IntelEndpoint{}, OSVEndpoint{}).Execute(context.Background(), json.RawMessage(`{"update_db":true}`)); !errors.Is(err, ErrOSVCacheUnknown) {
		t.Fatalf("err = %v, want ErrOSVCacheUnknown", err)
	}
	cache := filepath.Join(testenv.TempDir(t), "osv-scalibr")
	if _, err := newOSVScanTool(scannerHost{root: root}, IntelEndpoint{}, OSVEndpoint{CacheDir: cache}).Execute(context.Background(), json.RawMessage(`{"update_db":true}`)); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	if !strings.Contains(args, "--offline-vulnerabilities --download-offline-databases") || strings.Contains(args, " --offline ") {
		t.Errorf("argv = %q", args)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Errorf("cache dir not made: %v", err)
	}
}

// The scanner's exit code, not its wording, says what happened.
func TestOSVScanSeparatesNoDatabaseFromNoSourcesFromACleanRun(t *testing.T) {
	root := workspace(t, "go.mod")
	tl := newOSVScanTool(scannerHost{root: root}, IntelEndpoint{}, OSVEndpoint{})
	cases := []struct {
		code int
		want error
	}{{127, ErrOSVNoDatabase}, {128, ErrOSVNoSources}, {2, ErrScannerOutput}}
	for _, c := range cases {
		fakeScannerExit(t, "osv-scanner", "", "could not load db", c.code)
		_, err := tl.Execute(context.Background(), json.RawMessage(`{}`))
		if !errors.Is(err, c.want) {
			t.Errorf("exit %d: err = %v, want %v", c.code, err, c.want)
		}
	}
	fakeScannerExit(t, "osv-scanner", `{"results":[]}`, "", 0)
	out, err := tl.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil || !strings.Contains(out, "0 vulnerabilities in 0 packages") {
		t.Errorf("clean run: %q, %v", out, err)
	}
}

func TestResolveOSVCacheDirFollowsTheUserCacheDirectory(t *testing.T) {
	env := map[string]string{"XDG_CACHE_HOME": "/x/cache", "HOME": "/h"}
	getenv := func(k string) string { return env[k] }
	got := ResolveOSVCacheDir(getenv)
	if want := filepath.Join(userCacheBase(getenv), "osv-scalibr"); got != want || got == "" {
		t.Errorf("got %q, want %q", got, want)
	}
	if ResolveOSVCacheDir(func(string) string { return "" }) != "" {
		t.Error("no environment must name no directory")
	}
}

func TestCheckovScanRunsIaCFrameworksOnlyAndListsFailedChecks(t *testing.T) {
	root := workspace(t, "infra/main.tf")
	argsFile := fakeScannerExit(t, "checkov", checkovFixture, "", 1)
	out, err := newCheckovScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"infra"}`))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"--output json --quiet --compact --skip-download --framework terraform,terraform_json", "-d ./infra"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q missing %q", args, want)
		}
	}
	for _, banned := range []string{"sca_package", "secrets", "sast"} {
		if strings.Contains(args, banned) {
			t.Errorf("argv runs %s: %q", banned, args)
		}
	}
	for _, want := range []string{"checkov_scan: 14 failed checks, 27 passed (dockerfile 3 failed/20 passed; terraform 11 failed/7 passed)", "CKV_AWS_24 infra/main.tf:5-13 aws_security_group.sg", "CKV_DOCKER_7 infra/Dockerfile:1-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// Checkov exits 0 with an empty failed list for a file it could not parse.
func TestCheckovScanSaysWhenFilesWentUnchecked(t *testing.T) {
	root := workspace(t, "b.tf")
	fakeScannerExit(t, "checkov", `{"check_type":"terraform","results":{"failed_checks":[]},"summary":{"passed":0,"failed":0,"skipped":0,"parsing_errors":1,"resource_count":0,"checkov_version":"3.4.15"}}`, "", 0)
	out, err := newCheckovScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WARNING: 1 files could not be parsed") {
		t.Errorf("output:\n%s", out)
	}
}

func TestCheckovScanReadsEveryOutputShape(t *testing.T) {
	for name, body := range map[string]string{
		"single": `{"check_type":"dockerfile","results":{"failed_checks":[]},"summary":{"passed":3,"failed":0,"parsing_errors":0,"checkov_version":"3.4.15"}}`,
		"bare":   `{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,"resource_count":0,"checkov_version":"3.4.15"}`,
		"list":   "[]",
	} {
		if _, err := parseCheckov([]byte(body)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := parseCheckov([]byte("not json")); err == nil {
		t.Error("garbage must be refused")
	}
}

func TestCheckovScanRefusesUnknownFrameworksAndScansOneFile(t *testing.T) {
	root := workspace(t, "plan.json")
	argsFile := fakeScannerExit(t, "checkov", `[]`, "", 0)
	tl := newCheckovScanTool(scannerHost{root: root})
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"framework":["secrets"]}`)); err == nil {
		t.Error("secrets is not an IaC framework this tool runs")
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"plan.json","framework":["terraform_plan"]}`)); err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(readLines(t, argsFile), " "); !strings.Contains(args, "--framework terraform_plan -f ./plan.json") {
		t.Errorf("argv = %q", args)
	}
}
