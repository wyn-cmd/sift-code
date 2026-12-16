package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/egress"
)

const (
	cloudAcct    = "123456789012"
	cloudAKID    = "AKIAEXAMPLEKEY123456"
	cloudSecret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	cloudSession = "FwoGZXIvYXdzEBEaDEXAMPLESESSIONTOKEN"
)

const prowlerOK = `{"version":"5.55.0","counts":{"pass":14,"fail":3,"manual":0,"muted":0},"findings":[` +
	`{"c":"iam_policy_allows_privilege_escalation","s":"high","p":"iam","t":"Customer managed IAM policy does not allow privilege escalation","r":"arn:aws:iam::123456789012:policy/demo-star","g":"us-east-1","d":"Policy demo-star allows privilege escalation"},` +
	`{"c":"s3_bucket_default_encryption","s":"medium","p":"s3","t":"S3 bucket has default encryption enabled","r":"arn:aws:s3:::sift-demo-public-bucket","g":"us-east-1","d":"Bucket has no default encryption"},` +
	`{"c":"iam_check_saml_providers_sts","s":"low","p":"iam","t":"IAM SAML provider exists","r":"arn:aws:iam::123456789012:root","g":"us-east-1","d":"No SAML Providers found."}],` +
	`"ok":true,"account":"123456789012","arn":"arn:aws:iam::123456789012:user/audit"}`

// cloudCalls records what the stubbed container runtime was asked to do.
type cloudCalls struct {
	args    [][]string
	env     [][]string
	inspect []string
	result  scannerResult
	err     error
}

func TestCloudScanSchemasCarryTypedEnums(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		schema    json.RawMessage
	}{
		{"prowler_scan", "severity", (&prowlerScanTool{}).Schema()},
		{"checkov_scan", "framework", (&checkovScanTool{}).Schema()},
	} {
		var doc struct {
			Properties map[string]struct {
				Items struct {
					Enum []string `json:"enum"`
				} `json:"items"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(tc.schema, &doc); err != nil {
			t.Fatalf("%s schema is not JSON: %v", tc.name, err)
		}
		if got := doc.Properties[tc.key].Items.Enum; len(got) == 0 {
			t.Fatalf("%s %s enum is empty", tc.name, tc.key)
		}
	}
}

func cloudTool(t *testing.T, scope ...string) (*prowlerScanTool, *cloudCalls) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("prowler_scan runs on Linux only")
	}
	calls := &cloudCalls{result: scannerResult{stdout: []byte(prowlerOK)}}
	sockets := testenv.TempDir(t)
	ep := CloudEndpoint{Runtime: "podman", Image: "local/prowler:test", Scope: func() []string { return scope },
		Credentials: func() (CloudCredentials, bool) {
			return CloudCredentials{AccessKeyID: cloudAKID, SecretAccessKey: cloudSecret, SessionToken: cloudSession}, true
		},
		CredentialHint: "SIFT_AWS_ACCESS_KEY_ID & SIFT_AWS_SECRET_ACCESS_KEY",
		ListenSocket:   func(p *egress.Proxy) error { return p.ListenUnix(filepath.Join(sockets, egress.NewToken()+".sock")) }}
	tl := newProwlerScanTool(scannerHost{root: workspace(t), eng: testAuthority}, ep)
	tl.host.lookPath = func(string) (string, error) { return "/usr/bin/podman", nil }
	tl.host.inspect = func(_ context.Context, _ string, args ...string) (string, error) {
		calls.inspect = append(calls.inspect, strings.Join(args, " "))
		return "", nil
	}
	tl.host.run = func(_ context.Context, _ string, args, env []string, _ time.Duration) (scannerResult, error) {
		calls.args = append(calls.args, args)
		calls.env = append(calls.env, env)
		return calls.result, calls.err
	}
	tl.host.nextName = func() string { return "sift-code-cloud-test" }
	return tl, calls
}

func runCloud(tl *prowlerScanTool, args string) (string, error) {
	return tl.Execute(context.Background(), json.RawMessage(args))
}

func exitResult(code int, stdout string) scannerResult {
	return scannerResult{exitCode: code, stdout: []byte(stdout), stderr: "podman: boom"}
}

func TestProwlerPlanUsesOnlyAllowListedFlags(t *testing.T) {
	tl, _ := cloudTool(t)
	p, err := tl.plan(prowlerArgs{AccountID: cloudAcct, Regions: []string{"us-east-1", "ap-southeast-1"}, Services: []string{"iam", "s3"},
		Severity: []string{"high", "critical"}, Checks: []string{"iam_root_hardware_mfa_enabled"}}, "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(p.argv, " ")
	for _, want := range []string{"aws -b --no-color --log-level ERROR --output-formats json-ocsf --output-directory /tmp/out --output-filename scan --ignore-exit-code-3",
		"--region us-east-1 ap-southeast-1", "--service iam s3", "--severity high critical", "--check iam_root_hardware_mfa_enabled"} {
		if !strings.Contains(got, want) {
			t.Errorf("argv lacks %q:\n%s", want, got)
		}
	}
	for _, banned := range []string{"--push-to-cloud", "--fixer", "--security-hub", "--output-bucket", "--slack", "--shodan", "--checks-folder", "--profile", "--role", "--scan-secrets-validate", " -x "} {
		if strings.Contains(" "+got+" ", banned) {
			t.Errorf("argv carries %q, which uploads, changes the account or loads code:\n%s", banned, got)
		}
	}
	all, err := tl.plan(prowlerArgs{AccountID: cloudAcct, Regions: []string{"all"}}, "us-east-1")
	if err != nil || slices.Contains(all.argv, "--region") {
		t.Fatalf("all regions: err %v, argv %v", err, all.argv)
	}
	def, _ := tl.plan(prowlerArgs{AccountID: cloudAcct}, "eu-west-1")
	if !slices.Contains(def.argv, "eu-west-1") || def.limit != 50 || def.timeout.Minutes() != 20 {
		t.Errorf("defaults: argv %v limit %d timeout %v", def.argv, def.limit, def.timeout)
	}
}

func TestProwlerPlanRefusesWhatIsNotAllowListed(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	for name, args := range map[string]string{
		"short account":     `{"account_id":"12345"}`,
		"account with text": `{"account_id":"12345678901x"}`,
		"flag as service":   `{"account_id":"123456789012","services":["iam","--fixer"]}`,
		"flag as check":     `{"account_id":"123456789012","checks":["--push-to-cloud"]}`,
		"flag as region":    `{"account_id":"123456789012","regions":["--profile"]}`,
		"china region":      `{"account_id":"123456789012","regions":["cn-north-1"]}`,
		"govcloud region":   `{"account_id":"123456789012","regions":["us-gov-west-1"]}`,
		"all mixed":         `{"account_id":"123456789012","regions":["all","us-east-1"]}`,
		"unknown severity":  `{"account_id":"123456789012","severity":["urgent"]}`,
		"shell in service":  `{"account_id":"123456789012","services":["iam;id"]}`,
		"too many services": `{"account_id":"123456789012","services":[` + strings.Repeat(`"iam",`, 41) + `"iam"]}`,
	} {
		if _, err := runCloud(tl, args); !errors.Is(err, ErrCloudArgRejected) {
			t.Errorf("%s: err = %v, want ErrCloudArgRejected", name, err)
		}
	}
	if len(calls.args) != 0 {
		t.Fatalf("a container started for a rejected call: %v", calls.args)
	}
}

func TestProwlerRunIsHardenedAndCarriesNoSecretOnACommandLine(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	if _, err := runCloud(tl, `{"account_id":"123456789012","services":["iam"]}`); err != nil {
		t.Fatal(err)
	}
	if len(calls.args) != 1 {
		t.Fatalf("container started %d times, want 1", len(calls.args))
	}
	args := strings.Join(calls.args[0], "\n")
	for _, want := range []string{"--pull\nnever", "--network\nnone", "--read-only", "--cap-drop\nALL", "no-new-privileges", "label=disable", "io.sift-code.managed=cloud",
		",dst=/run/sift-egress.sock,readonly", "-e\nAWS_ACCESS_KEY_ID\n-e\nAWS_SECRET_ACCESS_KEY\n-e\nAWS_SESSION_TOKEN", "AWS_DEFAULT_REGION=us-east-1",
		"AWS_EC2_METADATA_DISABLED=true", "--entrypoint\n/home/prowler/.venv/bin/python\nlocal/prowler:test\n-I\n-c\n"} {
		if !strings.Contains(args, want) {
			t.Errorf("container args lack %q:\n%s", want, args)
		}
	}
	for _, net := range []string{"--publish", "--network\nhost", "--network\nbridge", "--add-host", "--dns"} {
		if strings.Contains(args, net) {
			t.Errorf("container args give the container a network of its own (%q)", net)
		}
	}
	for name, secret := range map[string]string{"access key": cloudAKID, "secret key": cloudSecret, "session token": cloudSession} {
		if strings.Contains(args, secret) {
			t.Errorf("the %s is on the container command line", name)
		}
	}
	env := strings.Join(calls.env[0], "\n")
	for _, want := range []string{"AWS_ACCESS_KEY_ID=" + cloudAKID, "AWS_SECRET_ACCESS_KEY=" + cloudSecret, "AWS_SESSION_TOKEN=" + cloudSession} {
		if !strings.Contains(env, want) {
			t.Errorf("the runtime client's environment lacks %s", strings.SplitN(want, "=", 2)[0])
		}
	}
	i := slices.Index(calls.args[0], prowlerRunScript)
	if i < 0 || len(calls.args[0]) < i+6 {
		t.Fatal("the script is not the -c argument")
	}
	rest := calls.args[0][i+1:]
	if rest[0] != cloudAcct || len(rest[1]) < 16 || rest[2] != "2000" || rest[3] != "aws" || !slices.Contains(rest, "--service") {
		t.Errorf("script arguments = %v", rest[:4])
	}
}

func TestProwlerExecuteRendersFindingsAndSavesThemAsEvidence(t *testing.T) {
	tl, _ := cloudTool(t, "aws:"+cloudAcct)
	out, err := runCloud(tl, `{"account_id":"123456789012"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AWS account 123456789012 (arn:aws:iam::123456789012:user/audit) · regions us-east-1 · Prowler 5.55.0",
		"Checks: 3 failed, 14 passed, 0 manual.", "Failed by severity: critical 0, high 1, medium 1, low 1, informational 0.", "Failed by service: iam 2, s3 1.",
		"[high] iam_policy_allows_privilege_escalation: Customer managed IAM policy does not allow privilege escalation",
		"arn:aws:s3:::sift-demo-public-bucket (us-east-1)", "Policy demo-star allows privilege escalation"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	m := regexp.MustCompile(`\.sift/scans/prowler-[0-9TZ]+\.json`).FindString(out)
	if m == "" {
		t.Fatalf("no saved file named:\n%s", out)
	}
	abs := filepath.Join(tl.h.root, m)
	info, err := os.Stat(abs)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v, mode %v", err, info)
	}
	var saved prowlerResult
	data, _ := os.ReadFile(abs)
	if err := json.Unmarshal(data, &saved); err != nil || len(saved.Findings) != 3 || saved.Account != cloudAcct {
		t.Fatalf("saved file = %s (%v)", data, err)
	}
}

func TestProwlerMaxFindingsTrimsTheListNotTheCounts(t *testing.T) {
	tl, _ := cloudTool(t, "aws:"+cloudAcct)
	out, err := runCloud(tl, `{"account_id":"123456789012","max_findings":1}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Checks: 3 failed") || !strings.Contains(out, "...and 2 more") || strings.Contains(out, "s3_bucket_default_encryption:") {
		t.Errorf("trimmed list wrong:\n%s", out)
	}
}

func TestProwlerWithoutCredentialsNeverStartsAContainer(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	tl.ep.Credentials = func() (CloudCredentials, bool) { return CloudCredentials{}, false }
	_, err := runCloud(tl, `{"account_id":"123456789012"}`)
	if !errors.Is(err, ErrCloudCredentials) || !strings.Contains(err.Error(), "SIFT_AWS_ACCESS_KEY_ID") {
		t.Fatalf("err = %v, want ErrCloudCredentials naming the variables", err)
	}
	if len(calls.args)+len(calls.inspect) != 0 {
		t.Fatal("the runtime was touched without credentials")
	}
}

func TestProwlerNeedsARuntimeAndAnImageAndAValidConfiguration(t *testing.T) {
	tl, _ := cloudTool(t, "aws:"+cloudAcct)
	tl.host.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := runCloud(tl, `{"account_id":"123456789012"}`); !errors.Is(err, ErrCloudNoRuntime) {
		t.Errorf("no runtime: err = %v", err)
	}
	tl, _ = cloudTool(t, "aws:"+cloudAcct)
	tl.host.inspect = func(context.Context, string, ...string) (string, error) { return "", errors.New("no such image") }
	if _, err := runCloud(tl, `{"account_id":"123456789012"}`); !errors.Is(err, ErrCloudImageMissing) || !strings.Contains(err.Error(), "sift-code cloud pull") {
		t.Errorf("no image: err = %v", err)
	}
	for name, mut := range map[string]func(*CloudEndpoint){
		"runtime": func(e *CloudEndpoint) { e.Runtime = "lxc" }, "image flag": func(e *CloudEndpoint) { e.Image = "--privileged" },
		"memory": func(e *CloudEndpoint) { e.Memory = "lots" }, "cpus": func(e *CloudEndpoint) { e.CPUs = "0" },
		"region": func(e *CloudEndpoint) { e.Region = "cn-north-1" },
	} {
		tl, calls := cloudTool(t, "aws:"+cloudAcct)
		mut(&tl.ep)
		tl.host.ep = tl.ep
		if _, err := runCloud(tl, `{"account_id":"123456789012"}`); !errors.Is(err, ErrCloudConfig) {
			t.Errorf("%s: err = %v, want ErrCloudConfig", name, err)
		}
		if len(calls.args) != 0 {
			t.Errorf("%s: a container started on a bad configuration", name)
		}
	}
}

func TestProwlerOutOfScopeNeedsAPersonAndHonoursNo(t *testing.T) {
	tl, calls := cloudTool(t, "aws:999999999999")
	_, err := runCloud(tl, `{"account_id":"123456789012"}`)
	if !errors.Is(err, ErrCloudApprovalRequired) || !strings.Contains(err.Error(), "sift-code cloud scope add aws:123456789012") {
		t.Fatalf("err = %v, want ErrCloudApprovalRequired naming the scope command", err)
	}
	no := &scanAnswer{allow: false}
	_, err = tl.Execute(tool.WithActiveScanApprover(context.Background(), no), json.RawMessage(`{"account_id":"123456789012"}`))
	if !errors.Is(err, ErrCloudDenied) || len(no.asked) != 1 || no.asked[0].Scanner != "prowler_scan" || no.asked[0].Target != "aws:123456789012" || no.asked[0].Profile != "aws-api-reads" {
		t.Fatalf("err = %v, asked %+v", err, no.asked)
	}
	if len(calls.args) != 0 {
		t.Fatal("a container started after the user declined")
	}
	yes := &scanAnswer{allow: true}
	if _, err = tl.Execute(tool.WithActiveScanApprover(context.Background(), yes), json.RawMessage(`{"account_id":"123456789012"}`)); err != nil || len(calls.args) != 1 {
		t.Fatalf("approved: err %v, containers %d", err, len(calls.args))
	}
}

func TestProwlerWithoutAnEngagementIsRefusedBeforeAnythingRuns(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	tl.h.eng = EngagementEndpoint{Settings: func() EngagementSettings { return EngagementSettings{} }}
	if _, err := runCloud(tl, `{"account_id":"123456789012"}`); err == nil || len(calls.args) != 0 {
		t.Fatalf("err = %v, containers %d: want a refusal & nothing started", err, len(calls.args))
	}
}

func TestProwlerContainerOutcomesAreReadFromTheExitCode(t *testing.T) {
	for _, c := range []struct {
		name string
		res  scannerResult
		is   error
		want []string
	}{
		{"account mismatch", exitResult(cloudExitMismatch, `{"error":"mismatch","account":"999999999999"}`), ErrCloudAccountMismatch, []string{"999999999999", cloudAcct, "nothing was audited"}},
		{"aws refuses the keys", exitResult(cloudExitAuth, `{"error":"auth","code":"InvalidClientTokenId"}`), ErrCloudIdentity, []string{"InvalidClientTokenId"}},
		{"proxy unreachable", exitResult(cloudExitAuth, `{"error":"auth","code":"ProxyConnectionError"}`), ErrCloudIdentity, []string{"ProxyConnectionError"}},
		{"root keys", exitResult(cloudExitRoot, `{"error":"root","account":"123456789012"}`), ErrCloudRootCredentials, []string{"SecurityAudit"}},
		{"prowler fails", exitResult(cloudExitProwler, `{"error":"prowler","exit":1,"tail":["boom","trace `+cloudSecret+`"]}`), ErrCloudProwler, []string{"exit 1", "boom"}},
		{"no output", exitResult(cloudExitOutput, `{"error":"output"}`), ErrCloudOutput, nil},
		{"unreadable success", exitResult(0, "not json"), ErrCloudOutput, nil},
		{"container did not run", exitResult(125, ""), ErrCloudRunner, []string{"exit 125", "boom"}},
	} {
		tl, calls := cloudTool(t, "aws:"+cloudAcct)
		calls.result = c.res
		_, err := runCloud(tl, `{"account_id":"123456789012"}`)
		if !errors.Is(err, c.is) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.is)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error lacks %q: %v", c.name, w, err)
			}
		}
		if strings.Contains(err.Error(), cloudSecret) {
			t.Errorf("%s: the error carries the secret key: %v", c.name, err)
		}
	}
}

func TestProwlerTimeoutRemovesTheContainer(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	calls.err = fmt.Errorf("podman: %w after 1s", ErrCloudTimeout)
	_, err := runCloud(tl, `{"account_id":"123456789012"}`)
	if !errors.Is(err, ErrCloudTimeout) || !slices.Contains(calls.inspect, "rm -f sift-code-cloud-test") {
		t.Fatalf("err = %v, runtime calls %v", err, calls.inspect)
	}
}

func TestProwlerNeverRunsWithoutAConfinedRoute(t *testing.T) {
	tl, calls := cloudTool(t, "aws:"+cloudAcct)
	tl.ep.ListenSocket = nil
	if _, err := runCloud(tl, `{"account_id":"123456789012"}`); !errors.Is(err, ErrCloudUnconfined) {
		t.Errorf("no socket hook: err = %v", err)
	}
	tl.ep.ListenSocket = func(*egress.Proxy) error { return errors.New("read-only home") }
	if _, err := runCloud(tl, `{"account_id":"123456789012"}`); !errors.Is(err, ErrCloudUnconfined) {
		t.Errorf("socket failure: err = %v", err)
	}
	if len(calls.args) != 0 {
		t.Fatal("a container started with no confined route")
	}
}

func TestProwlerScopeProxyAdmitsOnlyAWSAPIDomains(t *testing.T) {
	pol := egress.Policy{Allow: cloudAllowedHosts}
	for _, ok := range []string{"sts.amazonaws.com", "iam.amazonaws.com", "s3.us-east-1.amazonaws.com", "sift-demo.s3.amazonaws.com", "bedrock.us-east-1.api.aws"} {
		if r := pol.Decide(ok); r != "" {
			t.Errorf("%s refused (%s)", ok, r)
		}
	}
	for _, no := range []string{"cloud.prowler.com", "api.prowler.com", "hooks.slack.com", "api.shodan.io", "github.com", "pypi.org", "amazonaws.com", "amazonaws.com.evil.example", "evilamazonaws.com", "169.254.169.254", "127.0.0.1"} {
		if r := pol.Decide(no); r == "" {
			t.Errorf("%s was admitted", no)
		}
	}
}

func TestCloudScopeEntriesAreAccountIDsAndNeverHosts(t *testing.T) {
	for in, want := range map[string]string{"123456789012": "aws:123456789012", "AWS:123456789012": "aws:123456789012", " aws:123456789012 ": "aws:123456789012"} {
		if got, err := NormalizeCloudScopeEntry(in); err != nil || got != want {
			t.Errorf("%q → %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "example.com", "10.0.0.0/8", "*.amazonaws.com", "12345", "1234567890123", "aws:abc"} {
		if _, err := NormalizeCloudScopeEntry(bad); !errors.Is(err, ErrCloudArgRejected) {
			t.Errorf("%q accepted (%v)", bad, err)
		}
	}
	if scopeCovers([]string{"aws:123456789012"}, "123456789012", nil) || scopeCovers([]string{"*.example.com"}, "aws:123456789012", nil) {
		t.Error("an account entry & a host entry matched each other")
	}
}

func TestScrubCloudRemovesEveryCredentialValue(t *testing.T) {
	c := CloudCredentials{AccessKeyID: cloudAKID, SecretAccessKey: cloudSecret, SessionToken: cloudSession}
	got := scrubCloud("a "+cloudSecret+" b "+cloudSession+" c "+cloudAKID, c)
	for _, s := range []string{cloudSecret, cloudSession, cloudAKID} {
		if strings.Contains(got, s) {
			t.Fatalf("scrub left %q in %q", s, got)
		}
	}
	if scrubCloud("plain", CloudCredentials{}) != "plain" {
		t.Error("empty credentials changed the text")
	}
}

func TestProwlerScriptAndHostAgreeOnTheExitCodes(t *testing.T) {
	m := regexp.MustCompile(`EXIT_MISMATCH, EXIT_AUTH, EXIT_ROOT, EXIT_PROWLER, EXIT_OUTPUT = ([0-9, ]+)`).FindStringSubmatch(prowlerRunScript)
	want := fmt.Sprintf("%d, %d, %d, %d, %d", cloudExitMismatch, cloudExitAuth, cloudExitRoot, cloudExitProwler, cloudExitOutput)
	if m == nil || m[1] != want {
		t.Fatalf("script codes %v, host codes %s", m, want)
	}
}

const pyLoad = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("r", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print(json.dumps(m.project(json.load(open(sys.argv[2])), int(sys.argv[3]))))
`

// The projection runs on Prowler's real output (captured from Prowler 5.55.0 against a mock AWS).
func TestProwlerProjectionOfRealOutputKeepsFailuresAndDropsResourceData(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	script := filepath.Join(workspace(t), "prowler_run.py")
	if err := os.WriteFile(script, []byte(prowlerRunScript), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(py, "-I", "-c", pyLoad, script, "testdata/prowler_ocsf_sample.json", "10").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	var got prowlerResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if got.Version != "5.55.0" || got.Counts.Pass != 2 || got.Counts.Fail != 4 || len(got.Findings) != 4 {
		t.Fatalf("version %q counts %+v findings %d", got.Version, got.Counts, len(got.Findings))
	}
	var order []string
	for _, f := range got.Findings {
		order = append(order, f.Severity+":"+f.Check)
	}
	if strings.Join(order, " ") != "high:iam_customer_attached_policy_no_administrative_privileges medium:s3_bucket_acl_prohibited medium:s3_bucket_default_encryption low:iam_check_saml_providers_sts" {
		t.Errorf("order = %v", order)
	}
	f := got.Findings[1]
	if f.Service != "s3" || f.Resource != "arn:aws:s3:::sift-demo-public-bucket" || f.Region == "" || f.Title == "" {
		t.Errorf("row = %+v", f)
	}
	for _, leak := range []string{"75aa57f09aa0", "owner_id", "public_access_block", "CIS-", "compliance", "ENS-RD2022"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("the projection carries %q from the raw record", leak)
		}
	}
	limited, err := exec.Command(py, "-I", "-c", pyLoad, script, "testdata/prowler_ocsf_sample.json", "2").CombinedOutput()
	var lim prowlerResult
	if err != nil || json.Unmarshal(limited, &lim) != nil || len(lim.Findings) != 2 || lim.Counts.Fail != 4 || lim.Findings[0].Severity != "high" {
		t.Errorf("limit 2: %v %s", err, limited)
	}
}
