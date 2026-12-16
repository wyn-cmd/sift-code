package sift

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/safety/egress"
)

//go:embed prowler_run.py
var prowlerRunScript string

var (
	// ErrCloudNoRuntime means neither podman nor docker (or the configured runtime) is on PATH.
	ErrCloudNoRuntime = errors.New("no container runtime found, install podman or docker or set [sift.cloud] runtime")
	// ErrCloudConfig means [sift.cloud] holds an invalid setting.
	ErrCloudConfig = errors.New("invalid [sift.cloud] setting")
	// ErrCloudImageMissing means the Prowler container image is not present locally.
	ErrCloudImageMissing = errors.New("the Prowler container image is not present locally, run sift-code cloud pull")
	// ErrCloudArgRejected means an argument is outside what the read-only audit allows.
	ErrCloudArgRejected = errors.New("cloud posture argument is not allowed")
	// ErrCloudCredentials means the AWS credential variables are not set.
	ErrCloudCredentials = errors.New("AWS credentials are not set in the environment")
	// ErrCloudIdentity means AWS did not accept the credentials, or could not be reached through the scope proxy.
	ErrCloudIdentity = errors.New("AWS did not accept the credentials")
	// ErrCloudAccountMismatch means the credentials belong to another account than the one approved.
	ErrCloudAccountMismatch = errors.New("the credentials belong to a different AWS account than the one approved")
	// ErrCloudRootCredentials means the credentials are the account's root user, which an audit must not use.
	ErrCloudRootCredentials = errors.New("the credentials are the account's root user")
	// ErrCloudUnconfined means the scope proxy could not be opened, so the container would have no confined route.
	ErrCloudUnconfined = errors.New("scan refused: the scope proxy for the container could not be opened")
	// ErrCloudProwler means Prowler itself exited with an error.
	ErrCloudProwler = errors.New("prowler failed")
	// ErrCloudOutput means Prowler finished without findings the tool could read.
	ErrCloudOutput = errors.New("prowler produced no readable findings")
	// ErrCloudTimeout means the container exceeded its deadline.
	ErrCloudTimeout = errors.New("the prowler container timed out")
	// ErrCloudRunner means the container did not run at all.
	ErrCloudRunner = errors.New("the prowler container did not run")
	// ErrCloudApprovalRequired: the account is outside scope & no person is attached to approve it.
	ErrCloudApprovalRequired = errors.New("account is outside the scan scope and no approver is attached")
	// ErrCloudDenied: the user declined auditing the account.
	ErrCloudDenied = errors.New("the user declined auditing this account")
)

const (
	// CloudDefaultImage is the upstream Prowler 5.55.0 multi-arch index, pinned by digest so each platform gets its own image.
	CloudDefaultImage = "docker.io/toniblyx/prowler@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f"
	// CloudDefaultRegion is the region audited when neither the call nor the settings name one.
	CloudDefaultRegion = "us-east-1"
	cloudLabelValue    = "cloud"
	cloudNamePrefix    = "sift-code-cloud-"
	cloudSocketMount   = "/run/sift-egress.sock"
	// cloudScopePrefix keeps an account id from ever matching a host name in a scope list.
	cloudScopePrefix = "aws:"
)

// Exit codes prowler_run.py ends with, read structurally.
const (
	cloudExitMismatch = 10 + iota
	cloudExitAuth
	cloudExitRoot
	cloudExitProwler
	cloudExitOutput
)

// cloudAllowedHosts are the AWS API domains the container's proxy admits; nothing else is reachable.
var cloudAllowedHosts = []string{"*.amazonaws.com", "*.api.aws"}

// CloudCredentials are the AWS access values, resolved at call time & never stored or echoed.
type CloudCredentials struct{ AccessKeyID, SecretAccessKey, SessionToken string }

// CloudEndpoint holds the user-only [sift.cloud] settings prowler_scan reads. Scope &
// Credentials are read on every call so a change made mid-session applies at once.
type CloudEndpoint struct {
	Runtime, Image, Memory, CPUs, Region string
	Scope                                func() []string
	Credentials                          func() (CloudCredentials, bool)
	// CredentialHint names the variables to set when Credentials reports none.
	CredentialHint string
	ListenSocket   func(*egress.Proxy) error
}

// CloudStatus reports the runtime, whether the image is present, & the resource bounds.
type CloudStatus struct {
	Runtime, Image, Region, Memory, CPUs string
	ImagePresent                         bool
	Err                                  error
}

type cloudHost struct {
	ep       CloudEndpoint
	lookPath func(string) (string, error)
	run      func(ctx context.Context, bin string, args, env []string, timeout time.Duration) (scannerResult, error)
	inspect  func(ctx context.Context, bin string, args ...string) (string, error)
	nextName func() string
}

func newCloudHost(ep CloudEndpoint) *cloudHost {
	return &cloudHost{
		ep:       ep,
		lookPath: exec.LookPath,
		run: func(ctx context.Context, bin string, args, env []string, timeout time.Duration) (scannerResult, error) {
			return runContainerEnv(ctx, bin, args, env, timeout, ErrCloudTimeout)
		},
		inspect:  runContainerCLI,
		nextName: func() string { return managedContainerName(cloudNamePrefix) },
	}
}

func (h *cloudHost) normalized() CloudEndpoint {
	ep := h.ep
	ep.Runtime = strings.TrimSpace(ep.Runtime)
	for _, f := range []struct {
		v   *string
		def string
	}{{&ep.Image, CloudDefaultImage}, {&ep.Memory, "4g"}, {&ep.CPUs, "2"}, {&ep.Region, CloudDefaultRegion}} {
		if *f.v = strings.TrimSpace(*f.v); *f.v == "" {
			*f.v = f.def
		}
	}
	return ep
}

func (h *cloudHost) validate() (CloudEndpoint, error) {
	ep := h.normalized()
	switch ep.Runtime {
	case "", "podman", "docker":
	default:
		return ep, fmt.Errorf("%w: runtime %q (use podman or docker)", ErrCloudConfig, ep.Runtime)
	}
	if strings.HasPrefix(ep.Image, "-") || strings.ContainsAny(ep.Image, " \t\r\n") {
		return ep, fmt.Errorf("%w: image %q", ErrCloudConfig, ep.Image)
	}
	if !containerMemoryRe.MatchString(ep.Memory) {
		return ep, fmt.Errorf("%w: memory %q (use a size such as 4g)", ErrCloudConfig, ep.Memory)
	}
	if n, err := strconv.ParseFloat(ep.CPUs, 64); !containerCPUsRe.MatchString(ep.CPUs) || err != nil || n < 0.25 || n > 64 {
		return ep, fmt.Errorf("%w: cpus %q (use a number between 0.25 and 64)", ErrCloudConfig, ep.CPUs)
	}
	if !cloudRegionRe.MatchString(ep.Region) {
		return ep, fmt.Errorf("%w: region %q (a commercial AWS region such as us-east-1)", ErrCloudConfig, ep.Region)
	}
	return ep, nil
}

// ready answers the runtime binary & the image to run, or why neither can be used.
func (h *cloudHost) ready(ctx context.Context) (ep CloudEndpoint, bin string, err error) {
	if ep, err = h.validate(); err != nil {
		return ep, "", err
	}
	if _, bin, err = findContainerRuntime(h.lookPath, ep.Runtime, ErrCloudNoRuntime); err != nil {
		return ep, "", err
	}
	if _, err = h.inspect(ctx, bin, "image", "inspect", ep.Image); err != nil {
		return ep, bin, fmt.Errorf("%w (%s)", ErrCloudImageMissing, ep.Image)
	}
	return ep, bin, nil
}

// runArgs builds a hardened container invocation with no network at all: the only way out
// is the bind-mounted socket to the host's allow-listed proxy. Credentials ride the runtime
// client's environment ("-e NAME"), so no secret is on any command line.
func (h *cloudHost) runArgs(ep CloudEndpoint, name, socket string, withToken bool, script []string) []string {
	args := []string{
		"run", "--rm", "--pull", "never",
		"--name", name,
		"--network", "none",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=1g",
		"-e", "HOME=/tmp",
		"--memory", ep.Memory,
		"--cpus", ep.CPUs,
		"--pids-limit", "512",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		// SELinux denies an unlabelled bind mount of the proxy socket.
		"--security-opt", "label=disable",
		"--label", managedContainerLabelKey + "=" + cloudLabelValue,
		"--mount", "type=bind,src=" + socket + ",dst=" + cloudSocketMount + ",readonly",
		"-e", "AWS_ACCESS_KEY_ID", "-e", "AWS_SECRET_ACCESS_KEY",
	}
	if withToken {
		args = append(args, "-e", "AWS_SESSION_TOKEN")
	}
	args = append(args, "-e", "AWS_DEFAULT_REGION="+ep.Region, "-e", "AWS_EC2_METADATA_DISABLED=true",
		"--entrypoint", "/home/prowler/.venv/bin/python", ep.Image, "-I", "-c", prowlerRunScript)
	return append(args, script...)
}

// runIn runs one scan container & removes it when the run is cut short.
func (h *cloudHost) runIn(ctx context.Context, ep CloudEndpoint, bin, socket string, creds CloudCredentials, script []string, timeout time.Duration) (scannerResult, error) {
	name := h.nextName()
	env := []string{"AWS_ACCESS_KEY_ID=" + creds.AccessKeyID, "AWS_SECRET_ACCESS_KEY=" + creds.SecretAccessKey}
	if creds.SessionToken != "" {
		env = append(env, "AWS_SESSION_TOKEN="+creds.SessionToken)
	}
	args := withContainerUser(bin, h.runArgs(ep, name, socket, creds.SessionToken != "", script))
	res, err := h.run(ctx, bin, args, env, timeout)
	if err != nil && (errors.Is(err, ErrCloudTimeout) || ctx.Err() != nil) {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = h.inspect(cleanCtx, bin, "rm", "-f", name)
	}
	return res, err
}

// StopCloud removes any stray containers carrying sift-code's cloud label.
func StopCloud(ctx context.Context, ep CloudEndpoint) (int, error) {
	h := newCloudHost(ep)
	valid, err := h.validate()
	if err != nil {
		return 0, err
	}
	_, bin, err := findContainerRuntime(h.lookPath, valid.Runtime, ErrCloudNoRuntime)
	if err != nil {
		return 0, err
	}
	out, err := h.inspect(ctx, bin, "ps", "--all", "--quiet", "--filter", "label="+managedContainerLabelKey+"="+cloudLabelValue)
	if err != nil {
		return 0, fmt.Errorf("listing cloud posture containers: %w", err)
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return 0, nil
	}
	if _, err := h.inspect(ctx, bin, append([]string{"rm", "-f"}, ids...)...); err != nil {
		return 0, fmt.Errorf("removing cloud posture containers: %w", err)
	}
	return len(ids), nil
}

// ProbeCloud reports the runtime, local image state, & limits without pulling or running anything.
func ProbeCloud(ctx context.Context, ep CloudEndpoint) CloudStatus {
	h := newCloudHost(ep)
	norm := h.normalized()
	st := CloudStatus{Image: norm.Image, Region: norm.Region, Memory: norm.Memory, CPUs: norm.CPUs}
	valid, err := h.validate()
	if err != nil {
		st.Err = err
		return st
	}
	name, path, err := findContainerRuntime(h.lookPath, valid.Runtime, ErrCloudNoRuntime)
	if err != nil {
		st.Err = err
		return st
	}
	st.Runtime = name
	_, ierr := h.inspect(ctx, path, "image", "inspect", valid.Image)
	st.ImagePresent = ierr == nil
	return st
}

// PullCloud makes the Prowler image present on user command & returns its reference.
func PullCloud(ctx context.Context, ep CloudEndpoint, stdout, stderr io.Writer) (string, error) {
	h := newCloudHost(ep)
	valid, err := h.validate()
	if err != nil {
		return "", err
	}
	_, path, err := findContainerRuntime(h.lookPath, valid.Runtime, ErrCloudNoRuntime)
	if err != nil {
		return "", err
	}
	if err := buildOrPullImage(ctx, path, valid.Image, nil, stdout, stderr); err != nil {
		return "", err
	}
	return valid.Image, nil
}
