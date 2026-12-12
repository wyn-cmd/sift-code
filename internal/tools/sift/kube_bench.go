package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type kubeBenchTool struct{ h scannerHost }

func newKubeBenchTool(h scannerHost) *kubeBenchTool { return &kubeBenchTool{h: h} }

var (
	kubeBenchTargets = []string{"master", "controlplane", "node", "etcd", "policies"}
	kubeBenchName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,40}$`)
)

func (t *kubeBenchTool) Name() string { return "kube_bench" }
func (t *kubeBenchTool) Description() string {
	return "Run kube-bench (CIS Kubernetes Benchmark) on this host, read-only, and list failing and warning checks with their remediation. Run it on a cluster node: it reads local Kubernetes config files and processes, so checks it cannot read come back as WARN when sift-code is not running as root."
}
func (t *kubeBenchTool) ReadOnly() bool { return true }
func (t *kubeBenchTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "targets": { "type": "array", "items": { "type": "string", "enum": ["master", "controlplane", "node", "etcd", "policies"] }, "description": "Benchmark sections to run (default: kube-bench detects them)." },
    "benchmark": { "type": "string", "description": "CIS benchmark version, e.g. cis-1.9 or eks-1.5.0 (default: detected from the cluster version)." },
    "status": { "type": "array", "items": { "type": "string", "enum": ["FAIL", "WARN", "PASS", "INFO"] }, "description": "Check results to list (default FAIL and WARN)." },
    "max_findings": { "type": "integer", "description": "Checks to list (default 60, max 300)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 180, max 600)." }
  }
}`)
}

type kubeBenchReport struct {
	Controls []struct {
		ID     string `json:"id"`
		Text   string `json:"text"`
		Groups []struct {
			ID     string `json:"section"`
			Text   string `json:"desc"`
			Checks []struct {
				ID          string `json:"test_number"`
				Text        string `json:"test_desc"`
				Status      string `json:"status"`
				Scored      bool   `json:"scored"`
				Remediation string `json:"remediation"`
				Reason      string `json:"reason"`
			} `json:"results"`
		} `json:"tests"`
	} `json:"Controls"`
	Totals struct {
		Pass int `json:"total_pass"`
		Fail int `json:"total_fail"`
		Warn int `json:"total_warn"`
		Info int `json:"total_info"`
	} `json:"Totals"`
}

func (t *kubeBenchTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Targets     []string `json:"targets"`
		Benchmark   string   `json:"benchmark"`
		Status      []string `json:"status"`
		MaxFindings int      `json:"max_findings"`
		TimeoutSec  int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("kube_bench: invalid args: %w", err)
	}
	argv, err := kubeBenchArgv(args.Targets, args.Benchmark)
	if err != nil {
		return "", fmt.Errorf("kube_bench: %w", err)
	}
	want := map[string]bool{"FAIL": true, "WARN": true}
	if len(args.Status) > 0 {
		want = map[string]bool{}
		for _, s := range args.Status {
			want[strings.ToUpper(s)] = true
		}
	}
	res, err := t.h.run(ctx, "kube-bench", argv, nil, clampTimeout(args.TimeoutSec, 180, 600))
	if err != nil {
		return "", fmt.Errorf("kube_bench: %w", err)
	}
	var rep kubeBenchReport
	if err := json.Unmarshal(res.stdout, &rep); err != nil {
		return "", fmt.Errorf("kube_bench: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	return capRender(renderKubeBench(rep, want, clampCount(args.MaxFindings, 60, 300))), nil
}

func kubeBenchArgv(targets []string, benchmark string) ([]string, error) {
	argv := []string{"run", "--json"}
	if len(targets) > 0 {
		for _, tg := range targets {
			if !slices.Contains(kubeBenchTargets, tg) {
				return nil, fmt.Errorf("target %q: want one of %s", tg, strings.Join(kubeBenchTargets, ", "))
			}
		}
		argv = append(argv, "--targets", strings.Join(targets, ","))
	}
	if benchmark != "" {
		if !kubeBenchName.MatchString(benchmark) {
			return nil, fmt.Errorf("benchmark %q: want a name such as cis-1.9", benchmark)
		}
		argv = append(argv, "--benchmark", benchmark)
	}
	return argv, nil
}

func renderKubeBench(rep kubeBenchReport, want map[string]bool, max int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "kube_bench: PASS=%d FAIL=%d WARN=%d INFO=%d\n", rep.Totals.Pass, rep.Totals.Fail, rep.Totals.Warn, rep.Totals.Info)
	n := 0
	for _, c := range rep.Controls {
		for _, g := range c.Groups {
			for _, ck := range g.Checks {
				if !want[ck.Status] {
					continue
				}
				if n == max {
					b.WriteString("... more checks not listed (raise max_findings or filter status)\n")
					return b.String()
				}
				n++
				scored := "not scored"
				if ck.Scored {
					scored = "scored"
				}
				fmt.Fprintf(&b, "- [%s] %s %s (%s)", ck.Status, ck.ID, oneLine(ck.Text, 140), scored)
				if ck.Reason != "" {
					fmt.Fprintf(&b, "; reason: %s", oneLine(ck.Reason, 120))
				}
				if ck.Remediation != "" && ck.Status != "PASS" {
					fmt.Fprintf(&b, "; fix: %s", oneLine(ck.Remediation, 200))
				}
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}
