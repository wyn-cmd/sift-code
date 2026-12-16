package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/safety/egress"
)

var (
	cloudAccountRe = regexp.MustCompile(`^[0-9]{12}$`)
	cloudRegionRe  = regexp.MustCompile(`^(us|eu|ap|ca|sa|me|af|il|mx)-[a-z]+-[0-9]$`)
	cloudServiceRe = regexp.MustCompile(`^[a-z0-9_]{2,40}$`)
	cloudCheckRe   = regexp.MustCompile(`^[a-z0-9_]{3,120}$`)
)

var cloudSeverities = []string{"critical", "high", "medium", "low", "informational"}

// cloudProjectLimit bounds the findings the container prints; the caller's max_findings trims further.
const cloudProjectLimit = 2000

type prowlerScanTool struct {
	h    scannerHost
	ep   CloudEndpoint
	host *cloudHost
}

func newProwlerScanTool(h scannerHost, ep CloudEndpoint) *prowlerScanTool {
	return &prowlerScanTool{h: h, ep: ep, host: newCloudHost(ep)}
}

func (t *prowlerScanTool) Name() string { return "prowler_scan" }
func (t *prowlerScanTool) Description() string {
	return "Audit one AWS account's security configuration with Prowler, read-only: IAM, S3, networking, logging, encryption & more. The user sets the AWS credentials in the environment (SIFT_AWS_ACCESS_KEY_ID, SIFT_AWS_SECRET_ACCESS_KEY, optional SIFT_AWS_SESSION_TOKEN); never ask for, pass or echo keys. Runs in a container with no network except a proxy for AWS API domains, refuses root credentials & credentials of another account than account_id, & never changes the account. An account outside the user's scan scope is put to the user. Lists failed checks by severity with check id, resource & detail."
}
func (t *prowlerScanTool) ReadOnly() bool { return false }
func (t *prowlerScanTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type":     "object",
		"required": []string{"account_id"},
		"properties": map[string]any{
			"account_id":   map[string]any{"type": "string", "description": "The 12-digit AWS account to audit. Must be the account the credentials belong to."},
			"regions":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Regions to audit, or the single value all (slow). Default: the configured region."},
			"services":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Only these services, e.g. iam, s3, ec2 (default: all)."},
			"severity":     map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": cloudSeverities}, "description": "Only checks of these severities."},
			"checks":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Only these Prowler check ids."},
			"max_findings": map[string]any{"type": "integer", "description": "Failed checks to list (default 50, max 500)."},
			"timeout_sec":  map[string]any{"type": "integer", "description": "Timeout in seconds (default 1200, max 3600)."},
		},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

type prowlerArgs struct {
	AccountID   string   `json:"account_id"`
	Regions     []string `json:"regions"`
	Services    []string `json:"services"`
	Severity    []string `json:"severity"`
	Checks      []string `json:"checks"`
	MaxFindings int      `json:"max_findings"`
	TimeoutSec  int      `json:"timeout_sec"`
}

// prowlerPlan is a call after every field has been checked against an allow-list.
type prowlerPlan struct {
	account string
	regions []string
	argv    []string
	limit   int
	timeout time.Duration
}

// prowlerBaseArgv is every fixed flag; nothing a caller supplies can add one. The flags this
// list leaves out (--push-to-cloud, --fixer, --security-hub, --output-bucket, --slack, --shodan,
// --checks-folder, --profile, --role) upload findings, change the account, or load code.
var prowlerBaseArgv = []string{"aws", "-b", "--no-color", "--log-level", "ERROR", "--output-formats", "json-ocsf",
	"--output-directory", "/tmp/out", "--output-filename", "scan", "--ignore-exit-code-3"}

func cloudList(name string, vals []string, re *regexp.Regexp, max int) ([]string, error) {
	if len(vals) > max {
		return nil, fmt.Errorf("%w: %s lists %d entries, the limit is %d", ErrCloudArgRejected, name, len(vals), max)
	}
	for _, v := range vals {
		if !re.MatchString(v) {
			return nil, fmt.Errorf("%w: %s entry %q", ErrCloudArgRejected, name, v)
		}
	}
	return vals, nil
}

func (t *prowlerScanTool) plan(a prowlerArgs, defaultRegion string) (prowlerPlan, error) {
	if !cloudAccountRe.MatchString(a.AccountID) {
		return prowlerPlan{}, fmt.Errorf("%w: account_id must be 12 digits, got %q", ErrCloudArgRejected, a.AccountID)
	}
	p := prowlerPlan{account: a.AccountID, limit: clampCount(a.MaxFindings, 50, 500), timeout: clampTimeout(a.TimeoutSec, 1200, 3600)}
	argv := slices.Clone(prowlerBaseArgv)
	regions := a.Regions
	if len(regions) == 0 {
		regions = []string{defaultRegion}
	}
	if !slices.Equal(regions, []string{"all"}) {
		rs, err := cloudList("regions", regions, cloudRegionRe, 20)
		if err != nil {
			return p, err
		}
		p.regions = rs
		argv = append(append(argv, "--region"), rs...)
	}
	for _, f := range []struct {
		flag, name string
		vals       []string
		re         *regexp.Regexp
		max        int
	}{
		{"--service", "services", a.Services, cloudServiceRe, 40},
		{"--severity", "severity", a.Severity, regexp.MustCompile("^(" + strings.Join(cloudSeverities, "|") + ")$"), 5},
		{"--check", "checks", a.Checks, cloudCheckRe, 50},
	} {
		vals, err := cloudList(f.name, f.vals, f.re, f.max)
		if err != nil {
			return p, err
		}
		if len(vals) > 0 {
			argv = append(append(argv, f.flag), vals...)
		}
	}
	p.argv = argv
	return p, nil
}

func (t *prowlerScanTool) credentials() (CloudCredentials, error) {
	if t.ep.Credentials != nil {
		if c, ok := t.ep.Credentials(); ok && c.AccessKeyID != "" && c.SecretAccessKey != "" {
			return c, nil
		}
	}
	return CloudCredentials{}, fmt.Errorf("%w (set %s)", ErrCloudCredentials, t.ep.CredentialHint)
}

func (t *prowlerScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a prowlerArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("prowler_scan: invalid args: %w", err)
	}
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("prowler_scan: %w: the container's route to AWS is a bind-mounted socket, which only Linux provides", ErrCloudUnconfined)
	}
	ep, err := t.host.validate()
	if err != nil {
		return "", fmt.Errorf("prowler_scan: %w", err)
	}
	p, err := t.plan(a, ep.Region)
	if err != nil {
		return "", fmt.Errorf("prowler_scan: %w", err)
	}
	creds, err := t.credentials()
	if err != nil {
		return "", fmt.Errorf("prowler_scan: %w", err)
	}
	ep, bin, err := t.host.ready(ctx)
	if err != nil {
		return "", fmt.Errorf("prowler_scan: %w", err)
	}
	release, err := t.authorise(ctx, p.account)
	if err != nil {
		return "", fmt.Errorf("prowler_scan: %w", err)
	}
	defer release()
	res, refused, err := t.scan(ctx, ep, bin, creds, p)
	if err != nil {
		return "", cloudFailure(err, creds, refused)
	}
	saved := t.save(ctx, res, cloudScopePrefix+p.account)
	return capRender(scrubCloud(renderProwler(res, p, saved, refused), creds)), nil
}

func (t *prowlerScanTool) authorise(ctx context.Context, account string) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	return authoriseScan(ctx, scanAuth{scanner: "prowler_scan", cli: "cloud", required: ErrCloudApprovalRequired, denied: ErrCloudDenied, h: t.h},
		scope, 0, cloudScopePrefix+account, nil, "aws-api-reads")
}

// scan starts a proxy that admits only AWS API domains & runs the container with no network
// of its own, so the proxy is its single route out.
func (t *prowlerScanTool) scan(ctx context.Context, ep CloudEndpoint, bin string, creds CloudCredentials, p prowlerPlan) (prowlerResult, []string, error) {
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	px, err := egress.Start(egress.Policy{Allow: cloudAllowedHosts}, egress.Options{
		Upstream: func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return prowlerResult{}, nil, fmt.Errorf("%w: %w", ErrCloudUnconfined, err)
	}
	defer px.Close()
	if t.ep.ListenSocket == nil {
		return prowlerResult{}, nil, ErrCloudUnconfined
	}
	if err := t.ep.ListenSocket(px); err != nil {
		return prowlerResult{}, nil, fmt.Errorf("%w: %w", ErrCloudUnconfined, err)
	}
	token := egress.NewToken()
	script := append([]string{p.account, token, strconv.Itoa(cloudProjectLimit)}, p.argv...)
	res, err := t.host.runIn(ctx, ep, bin, px.SocketPath(), creds, script, p.timeout)
	refused := px.Refusals(token)
	if err != nil {
		return prowlerResult{}, refused, err
	}
	out, err := interpretProwler(res, p.account)
	return out, refused, err
}
