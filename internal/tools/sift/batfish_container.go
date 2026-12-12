package sift

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"reasonix/internal/base/proc"
	"reasonix/internal/contract/tool"
)

var (
	// ErrBatfishNoRuntime means neither podman nor docker (or the configured runtime) is on PATH.
	ErrBatfishNoRuntime = errors.New("no container runtime: install podman or docker, or set [sift.batfish] runtime")
	// ErrBatfishApprovalRequired means no person is attached to approve starting the container.
	ErrBatfishApprovalRequired = errors.New("starting the Batfish container needs a person to approve it, and this session has no approver")
	// ErrBatfishStartDenied means the user declined to start the container.
	ErrBatfishStartDenied = errors.New("the user declined to start the Batfish container")
	// ErrBatfishStart means the runtime failed to start the container or it never became ready.
	ErrBatfishStart = errors.New("the Batfish container did not start")
	// ErrBatfishConfig means [sift.batfish] holds a value the host will not use.
	ErrBatfishConfig = errors.New("invalid [sift.batfish] setting")
)

const (
	// BatfishImage is batfish/batfish 2026.08.27.3685, pinned to its multi-arch index digest.
	BatfishImage        = "docker.io/batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55"
	batfishImageVersion = "2026.08.27.3685"
	// BatfishContainerName names the one container sift-code starts.
	BatfishContainerName = "sift-code-batfish"
	batfishLabelKey      = "io.sift-code.managed"
	batfishLabelValue    = "batfish"
	batfishServicePort   = 9996
)

var batfishMemory = regexp.MustCompile(`^[1-9][0-9]{0,5}[kmgKMG]?$`)

// BatfishEndpoint is the user's [sift.batfish] choice of runtime, host port and memory limit.
type BatfishEndpoint struct {
	Runtime string
	Port    int
	Memory  string
}

// batfishHost owns the lifecycle of the local Batfish container. A service already answering on the port is used as it is, and only a missing one is started.
type batfishHost struct {
	ep        BatfishEndpoint
	client    *batfishClient
	lookPath  func(string) (string, error)
	runCLI    func(ctx context.Context, bin string, args ...string) (string, error)
	readyWait time.Duration
	poll      time.Duration
	mu        sync.Mutex
}

func newBatfishHost(ep BatfishEndpoint) *batfishHost {
	return &batfishHost{
		ep:        ep,
		client:    newBatfishClient("http://127.0.0.1:" + strconv.Itoa(ep.Port)),
		lookPath:  exec.LookPath,
		runCLI:    runContainerCLI,
		readyWait: 3 * time.Minute,
		poll:      time.Second,
	}
}

func (h *batfishHost) validate() error {
	if h.ep.Port < 1 || h.ep.Port > 65535 {
		return fmt.Errorf("%w: port %d", ErrBatfishConfig, h.ep.Port)
	}
	if !batfishMemory.MatchString(h.ep.Memory) {
		return fmt.Errorf("%w: memory %q (use a size such as 8g)", ErrBatfishConfig, h.ep.Memory)
	}
	switch h.ep.Runtime {
	case "", "podman", "docker":
		return nil
	}
	return fmt.Errorf("%w: runtime %q (podman or docker)", ErrBatfishConfig, h.ep.Runtime)
}

// runtime resolves the container CLI from the configured one, else podman, else docker.
func (h *batfishHost) runtime() (name, path string, err error) {
	candidates := []string{"podman", "docker"}
	if h.ep.Runtime != "" {
		candidates = []string{h.ep.Runtime}
	}
	for _, c := range candidates {
		if p, lookErr := h.lookPath(c); lookErr == nil {
			return c, p, nil
		}
	}
	return "", "", ErrBatfishNoRuntime
}

// ensure makes the Batfish service answer on the port, starting the container after a fresh human approval when nothing is there.
func (h *batfishHost) ensure(ctx context.Context) error {
	if h.client.ready(ctx) {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.client.ready(ctx) {
		return nil
	}
	if err := h.validate(); err != nil {
		return err
	}
	name, path, err := h.runtime()
	if err != nil {
		return err
	}
	ids, err := h.managed(ctx, path)
	if err != nil {
		return err
	}
	for _, id := range ids {
		state, err := h.runCLI(ctx, path, "container", "inspect", "--format", "{{.State.Running}}", id)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrBatfishStart, name, err)
		}
		if strings.TrimSpace(state) == "true" {
			return h.waitReady(ctx, name, path)
		}
		if _, err := h.runCLI(ctx, path, "rm", "-f", id); err != nil {
			return fmt.Errorf("%w: removing stopped %s: %w", ErrBatfishStart, BatfishContainerName, err)
		}
	}
	approver, ok := tool.ContainerStartApproverFrom(ctx)
	if !ok {
		return ErrBatfishApprovalRequired
	}
	allow, err := approver.ApproveContainerStart(ctx, h.request(name))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBatfishStartDenied, err)
	}
	if !allow {
		return ErrBatfishStartDenied
	}
	startCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if _, err := h.runCLI(startCtx, path, h.runArgs()...); err != nil {
		return fmt.Errorf("%w: %s run: %w", ErrBatfishStart, name, err)
	}
	return h.waitReady(ctx, name, path)
}

func (h *batfishHost) request(runtime string) tool.ContainerStartRequest {
	return tool.ContainerStartRequest{
		Runtime: runtime,
		Image:   "batfish/batfish " + batfishImageVersion + " (" + BatfishImage + ")",
		Name:    BatfishContainerName,
		Address: "127.0.0.1:" + strconv.Itoa(h.ep.Port),
		Memory:  h.ep.Memory,
		Purpose: "batfish_query models network configs offline; no host folder is mounted and the image is downloaded if missing",
	}
}

// runArgs publishes only on loopback, mounts nothing, and labels the container so stop and cleanup can never reach a container sift-code did not start.
func (h *batfishHost) runArgs() []string {
	return []string{
		"run", "--detach", "--rm", "--pull", "missing",
		"--name", BatfishContainerName,
		"--label", batfishLabelKey + "=" + batfishLabelValue,
		"--publish", "127.0.0.1:" + strconv.Itoa(h.ep.Port) + ":" + strconv.Itoa(batfishServicePort),
		"--memory", h.ep.Memory,
		"--pids-limit", "4096",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		BatfishImage,
	}
}

func (h *batfishHost) managed(ctx context.Context, path string) ([]string, error) {
	out, err := h.runCLI(ctx, path, "ps", "--all", "--quiet", "--filter", "label="+batfishLabelKey+"="+batfishLabelValue)
	if err != nil {
		return nil, fmt.Errorf("%w: listing containers: %w", ErrBatfishStart, err)
	}
	return strings.Fields(out), nil
}

func (h *batfishHost) waitReady(ctx context.Context, name, path string) error {
	deadline := time.Now().Add(h.readyWait)
	for {
		if h.client.ready(ctx) {
			return nil
		}
		if time.Now().After(deadline) {
			logs, _ := h.runCLI(ctx, path, "logs", "--tail", "20", BatfishContainerName)
			return fmt.Errorf("%w: no answer on 127.0.0.1:%d after %s (%s logs: %s)", ErrBatfishStart, h.ep.Port, h.readyWait, name, stderrTail(logs))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(h.poll):
		}
	}
}

// Stop removes every container carrying the sift-code Batfish label and nothing else, returning how many it removed.
func (h *batfishHost) Stop(ctx context.Context) (int, error) {
	if err := h.validate(); err != nil {
		return 0, err
	}
	_, path, err := h.runtime()
	if err != nil {
		return 0, err
	}
	ids, err := h.managed(ctx, path)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	if _, err := h.runCLI(ctx, path, append([]string{"rm", "-f"}, ids...)...); err != nil {
		return 0, fmt.Errorf("removing %s: %w", BatfishContainerName, err)
	}
	return len(ids), nil
}

// BatfishStatus reports whether a Batfish service answers on the configured port and how many sift-code-labelled containers the runtime holds.
type BatfishStatus struct {
	Runtime   string
	Address   string
	Answering bool
	Managed   int
	Err       error
}

// StopBatfish removes the containers sift-code started for ep.
func StopBatfish(ctx context.Context, ep BatfishEndpoint) (int, error) {
	return newBatfishHost(ep).Stop(ctx)
}

// ProbeBatfish reports the service and container state for ep without starting anything.
func ProbeBatfish(ctx context.Context, ep BatfishEndpoint) BatfishStatus {
	h := newBatfishHost(ep)
	st := BatfishStatus{Address: "127.0.0.1:" + strconv.Itoa(ep.Port), Answering: h.client.ready(ctx)}
	if err := h.validate(); err != nil {
		st.Err = err
		return st
	}
	name, path, err := h.runtime()
	if err != nil {
		st.Err = err
		return st
	}
	st.Runtime = name
	ids, err := h.managed(ctx, path)
	st.Managed, st.Err = len(ids), err
	return st
}

func runContainerCLI(ctx context.Context, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	proc.HideWindow(cmd)
	stdout := &capBuffer{max: 1 << 20}
	stderr := &capBuffer{max: scannerMaxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return stdout.buf.String(), fmt.Errorf("%w: %s", err, stderrTail(string(bytes.TrimSpace(stderr.buf.Bytes()))))
	}
	return stdout.buf.String(), nil
}
