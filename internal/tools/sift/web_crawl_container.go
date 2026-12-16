package sift

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"reasonix/internal/contract/tool"
)

// ErrZapNoRuntime means no ZAP binary is on PATH and neither podman nor docker
// (or the configured runtime) is either.
var ErrZapNoRuntime = errors.New("no ZAP binary on PATH and no container runtime: install OWASP ZAP, or podman or docker, or set [sift.zap] runtime")

// ZapImage is OWASP ZAP's stable multi-arch index, pinned by digest.
const ZapImage = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

const zapLabelValue = "zap"

// runZapContainer runs ZAP's baseline scan once inside a pinned container, approved
// fresh like Batfish's container start, & removed (--rm) when the run ends. Unlike
// Batfish there is no standing service: one run, one container, gone.
func (t *webCrawlTool) runZapContainer(ctx context.Context, target scanTarget, req webCrawlRequest, timeout time.Duration) ([]webCrawlFinding, []byte, error) {
	runtime, path, err := zapRuntime(t.ep.Runtime)
	if err != nil {
		return nil, nil, err
	}
	approver, ok := tool.ContainerStartApproverFrom(ctx)
	if !ok {
		return nil, nil, ErrZapApprovalRequired
	}
	allow, err := approver.ApproveContainerStart(ctx, tool.ContainerStartRequest{
		Runtime: runtime, Image: ZapImage, Name: "sift-code-zap-run",
		Address: "none (outbound only, to the approved target)",
		Memory:  t.zapMemory(),
		Purpose: "web_crawl runs ZAP's baseline scan once against the approved target; the container is removed when the run ends",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrZapStartDenied, err)
	}
	if !allow {
		return nil, nil, ErrZapStartDenied
	}

	workDir, err := os.MkdirTemp("", "sift-zap-report-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(workDir)
	if err := os.Chmod(workDir, 0o777); err != nil { // the container's own user must be able to write its report here
		return nil, nil, err
	}

	args := []string{
		"run", "--rm",
		"--label", managedContainerLabelKey + "=" + zapLabelValue,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", t.zapMemory(),
		"--volume", workDir + ":/zap/wrk:rw",
		ZapImage,
		"zap-baseline.py", "-t", target.arg, "-J", "report.json", "-m", "2", "-I",
	}
	if name, value := webCrawlAuthHeader(req); name != "" {
		args = append(args, "-z", "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true "+
			"-config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr="+name+
			" -config replacer.full_list(0).regex=false -config \"replacer.full_list(0).replacement="+value+"\"")
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, runErr := runContainerCLI(runCtx, path, args...)
	report, rerr := os.ReadFile(filepath.Join(workDir, "report.json"))
	if rerr != nil {
		if runErr != nil {
			return nil, nil, fmt.Errorf("zap container produced no report: %w (%s)", runErr, stderrTail(out))
		}
		return nil, nil, fmt.Errorf("zap container produced no report: %s", stderrTail(out))
	}
	findings, perr := parseZapReport(report)
	if perr != nil {
		return nil, report, perr
	}
	return findings, report, nil
}

func (t *webCrawlTool) zapMemory() string {
	if m := strings.TrimSpace(t.ep.Memory); m != "" {
		return m
	}
	return "2g"
}

// ProbeZapRuntime resolves the container CLI sift-code zap status reports:
// the configured runtime, else podman, else docker.
func ProbeZapRuntime(configured string) (name, path string, err error) {
	return zapRuntime(configured)
}

// zapRuntime resolves the container CLI from the configured runtime, else podman, else docker.
func zapRuntime(configured string) (name, path string, err error) {
	return findContainerRuntime(exec.LookPath, configured, ErrZapNoRuntime)
}
