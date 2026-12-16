package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// prowlerRow is one failed check as prowler_run.py projects it; the full OCSF record,
// including each resource's raw data, never leaves the container.
type prowlerRow struct {
	Check    string `json:"c"`
	Severity string `json:"s"`
	Service  string `json:"p"`
	Title    string `json:"t"`
	Resource string `json:"r"`
	Region   string `json:"g"`
	Detail   string `json:"d"`
}

// prowlerResult is everything the container prints on stdout, success or refusal.
type prowlerResult struct {
	OK      bool     `json:"ok"`
	Error   string   `json:"error"`
	Code    string   `json:"code"`
	Exit    int      `json:"exit"`
	Tail    []string `json:"tail"`
	Account string   `json:"account"`
	ARN     string   `json:"arn"`
	Version string   `json:"version"`
	Counts  struct {
		Pass   int `json:"pass"`
		Fail   int `json:"fail"`
		Manual int `json:"manual"`
		Muted  int `json:"muted"`
	} `json:"counts"`
	Findings []prowlerRow `json:"findings"`
}

// interpretProwler reads the container's exit code, which names why a run stopped, &
// its stdout, which says the detail; the words of an error are never matched.
func interpretProwler(res scannerResult, approved string) (prowlerResult, error) {
	var out prowlerResult
	parsed := json.Unmarshal(res.stdout, &out) == nil
	switch res.exitCode {
	case 0:
		if !parsed || !out.OK {
			return out, ErrCloudOutput
		}
		return out, nil
	case cloudExitMismatch:
		return out, fmt.Errorf("%w: the credentials belong to account %s, not %s; nothing was audited", ErrCloudAccountMismatch, out.Account, approved)
	case cloudExitAuth:
		return out, fmt.Errorf("%w (AWS error code %s)", ErrCloudIdentity, out.Code)
	case cloudExitRoot:
		return out, fmt.Errorf("%w: use an IAM identity with the SecurityAudit & ViewOnlyAccess policies", ErrCloudRootCredentials)
	case cloudExitProwler:
		return out, fmt.Errorf("%w (exit %d): %s", ErrCloudProwler, out.Exit, strings.Join(out.Tail, " | "))
	case cloudExitOutput:
		return out, ErrCloudOutput
	}
	return out, fmt.Errorf("%w (exit %d): %s", ErrCloudRunner, res.exitCode, tailLines(res.stderr, 8))
}

// scrubbedError shows only scrubbed text & keeps the identity of the error it wraps, so a
// caller can tell a wrong account from a timeout without the secret ever being printed.
type scrubbedError struct {
	err  error
	text string
}

func (e scrubbedError) Error() string        { return e.text }
func (e scrubbedError) Is(target error) bool { return errors.Is(e.err, target) }

// cloudFailure is the error prowler_scan returns: identity kept, credentials scrubbed, & any
// host the scope proxy refused named, since that is often why AWS could not be reached.
func cloudFailure(err error, c CloudCredentials, refused []string) error {
	text := "prowler_scan: " + err.Error()
	if len(refused) > 0 {
		text += " [host] The scope proxy refused: " + strings.Join(refused, ", ") + ". The audit reaches only AWS API domains."
	}
	return scrubbedError{err: err, text: scrubCloud(text, c)}
}

// scrubCloud removes the credential values from text a library or Prowler produced.
func scrubCloud(s string, c CloudCredentials) string {
	for _, v := range []string{c.SecretAccessKey, c.SessionToken, c.AccessKeyID} {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[CLOUD CREDENTIAL REDACTED]")
		}
	}
	return s
}

func renderProwler(r prowlerResult, p prowlerPlan, saved string, refused []string) string {
	var b strings.Builder
	scope := "all regions"
	if len(p.regions) > 0 {
		scope = "regions " + strings.Join(p.regions, ", ")
	}
	fmt.Fprintf(&b, "AWS account %s (%s) · %s · Prowler %s\n", r.Account, r.ARN, scope, r.Version)
	fmt.Fprintf(&b, "Checks: %d failed, %d passed, %d manual", r.Counts.Fail, r.Counts.Pass, r.Counts.Manual)
	if r.Counts.Muted > 0 {
		fmt.Fprintf(&b, ", %d muted", r.Counts.Muted)
	}
	b.WriteString(".\n")
	if len(r.Findings) == 0 {
		b.WriteString("No failed checks.\n")
	} else {
		b.WriteString(prowlerBreakdown(r.Findings))
		if r.Counts.Fail > len(r.Findings) {
			fmt.Fprintf(&b, "The breakdown covers the %d most severe of %d failures.\n", len(r.Findings), r.Counts.Fail)
		}
		b.WriteString("\n")
		prowlerList(&b, r.Findings, p.limit)
	}
	if saved != "" {
		fmt.Fprintf(&b, "\nFull list of failed checks saved to %s (Prowler's raw output stays in the container).\n", saved)
	}
	if len(refused) > 0 {
		b.WriteString("[host] The scope proxy refused: " + strings.Join(refused, ", ") + ". The audit reaches only AWS API domains.\n")
	}
	return b.String()
}

func prowlerBreakdown(rows []prowlerRow) string {
	sev, svc := map[string]int{}, map[string]int{}
	for _, r := range rows {
		sev[r.Severity]++
		svc[r.Service]++
	}
	var parts []string
	for _, s := range cloudSeverities {
		parts = append(parts, fmt.Sprintf("%s %d", s, sev[s]))
	}
	names := make([]string, 0, len(svc))
	for n := range svc {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		return svc[names[i]] > svc[names[j]] || svc[names[i]] == svc[names[j]] && names[i] < names[j]
	})
	var by []string
	for _, n := range names {
		by = append(by, fmt.Sprintf("%s %d", n, svc[n]))
	}
	return "Failed by severity: " + strings.Join(parts, ", ") + ".\nFailed by service: " + strings.Join(by, ", ") + ".\n"
}

func prowlerList(b *strings.Builder, rows []prowlerRow, limit int) {
	for i, r := range rows {
		if i == limit {
			fmt.Fprintf(b, "...and %d more (raise max_findings, or narrow with services, severity or checks).\n", len(rows)-limit)
			return
		}
		fmt.Fprintf(b, "[%s] %s: %s\n  %s", r.Severity, r.Check, r.Title, r.Resource)
		if r.Region != "" {
			fmt.Fprintf(b, " (%s)", r.Region)
		}
		b.WriteString("\n")
		if r.Detail != "" && r.Detail != r.Title {
			fmt.Fprintf(b, "  %s\n", r.Detail)
		}
	}
}

// save keeps the projected failures under .sift/scans & records them on the ledger as evidence.
func (t *prowlerScanTool) save(ctx context.Context, r prowlerResult, subject string) string {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "prowler-"+t.h.now().UTC().Format("20060102T150405Z")+".json")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, data, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "prowler_scan", subject, rel, data)
	return filepath.ToSlash(rel)
}
