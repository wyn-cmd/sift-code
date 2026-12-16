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
)

//go:embed sleuthkit.Containerfile
var sleuthkitRecipe []byte

var (
	// ErrDiskNoRuntime means neither podman nor docker (or the configured runtime) is on PATH.
	ErrDiskNoRuntime = errors.New("no container runtime found, install podman or docker or set [sift.disk] runtime")
	// ErrDiskConfig means [sift.disk] holds an invalid setting.
	ErrDiskConfig = errors.New("invalid [sift.disk] setting")
	// ErrDiskImageMissing means a disk forensics container image is not present locally.
	ErrDiskImageMissing = errors.New("disk forensics container image is not present locally, run sift-code disk pull")
	// ErrDiskArgRejected means an argument is outside what the read-only disk tools allow.
	ErrDiskArgRejected = errors.New("disk forensics argument is not allowed")
	// ErrDiskEvidenceFile means the image path is not a readable regular file inside the workspace.
	ErrDiskEvidenceFile = errors.New("disk image must be a regular file inside the workspace")
	// ErrDiskTimeout means the container exceeded its deadline.
	ErrDiskTimeout = errors.New("disk forensics container timed out")
	// ErrDiskOutput means the container ended without output the tool could read.
	ErrDiskOutput = errors.New("disk forensics container produced no usable output")
)

const (
	// DiskDefaultTSKImage is built by pull from sleuthkitRecipe when [sift.disk] tsk_image is unset.
	DiskDefaultTSKImage = "localhost/sift-code-sleuthkit:4.12.1"
	// DiskDefaultPlasoImage is the upstream plaso image pinned by digest.
	DiskDefaultPlasoImage = "docker.io/log2timeline/plaso@sha256:3de91dfa0dd6885bf76f8a0c14ba4ce48e174e2acab97157aa0bbabe5a2d108e"
	diskLabelValue        = "disk"
	diskNamePrefix        = "sift-code-disk-"
	diskEvidenceMount     = "/evidence/image"
)

// DiskEndpoint holds the user-only [sift.disk] runtime, images, & resource limits.
type DiskEndpoint struct {
	Runtime    string
	TSKImage   string
	PlasoImage string
	Memory     string
	CPUs       string
}

// DiskStatus reports the runtime, which images are present locally, & the resource bounds.
type DiskStatus struct {
	Runtime      string
	TSKImage     string
	TSKPresent   bool
	PlasoImage   string
	PlasoPresent bool
	Memory       string
	CPUs         string
	Err          error
}

type diskImage int

const (
	diskSleuthKit diskImage = iota
	diskPlaso
)

type diskHost struct {
	root     string
	ep       DiskEndpoint
	lookPath func(string) (string, error)
	run      func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error)
	inspect  func(ctx context.Context, bin string, args ...string) (string, error)
	nextName func() string
}

func newDiskHost(root string, ep DiskEndpoint) *diskHost {
	return &diskHost{
		root:     root,
		ep:       ep,
		lookPath: exec.LookPath,
		run: func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error) {
			return runContainer(ctx, bin, args, timeout, ErrDiskTimeout)
		},
		inspect:  runContainerCLI,
		nextName: func() string { return managedContainerName(diskNamePrefix) },
	}
}

func (h *diskHost) normalized() DiskEndpoint {
	ep := h.ep
	ep.Runtime = strings.TrimSpace(ep.Runtime)
	ep.TSKImage = strings.TrimSpace(ep.TSKImage)
	if ep.TSKImage == "" {
		ep.TSKImage = DiskDefaultTSKImage
	}
	ep.PlasoImage = strings.TrimSpace(ep.PlasoImage)
	if ep.PlasoImage == "" {
		ep.PlasoImage = DiskDefaultPlasoImage
	}
	ep.Memory = strings.TrimSpace(ep.Memory)
	if ep.Memory == "" {
		ep.Memory = "4g"
	}
	ep.CPUs = strings.TrimSpace(ep.CPUs)
	if ep.CPUs == "" {
		ep.CPUs = "2"
	}
	return ep
}

func (h *diskHost) validate() (DiskEndpoint, error) {
	ep := h.normalized()
	switch ep.Runtime {
	case "", "podman", "docker":
	default:
		return ep, fmt.Errorf("%w: runtime %q (use podman or docker)", ErrDiskConfig, ep.Runtime)
	}
	for _, img := range []struct{ key, ref string }{{"tsk_image", ep.TSKImage}, {"plaso_image", ep.PlasoImage}} {
		if strings.HasPrefix(img.ref, "-") || strings.ContainsAny(img.ref, " \t\r\n") {
			return ep, fmt.Errorf("%w: %s %q", ErrDiskConfig, img.key, img.ref)
		}
	}
	if !containerMemoryRe.MatchString(ep.Memory) {
		return ep, fmt.Errorf("%w: memory %q (use a size such as 4g)", ErrDiskConfig, ep.Memory)
	}
	if !containerCPUsRe.MatchString(ep.CPUs) {
		return ep, fmt.Errorf("%w: cpus %q (use a number such as 2 or 1.5)", ErrDiskConfig, ep.CPUs)
	}
	if n, err := strconv.ParseFloat(ep.CPUs, 64); err != nil || n < 0.25 || n > 64 {
		return ep, fmt.Errorf("%w: cpus %q (must be between 0.25 and 64)", ErrDiskConfig, ep.CPUs)
	}
	return ep, nil
}

func (h *diskHost) runtime(ep DiskEndpoint) (name, path string, err error) {
	return findContainerRuntime(h.lookPath, ep.Runtime, ErrDiskNoRuntime)
}

func (h *diskHost) imagePresent(ctx context.Context, bin, image string) bool {
	_, err := h.inspect(ctx, bin, "image", "inspect", image)
	return err == nil
}

// ready validates the configuration & answers the runtime binary & image to
// run, or why neither can be used.
func (h *diskHost) ready(ctx context.Context, which diskImage) (ep DiskEndpoint, bin, image string, err error) {
	if ep, err = h.validate(); err != nil {
		return ep, "", "", err
	}
	if _, bin, err = h.runtime(ep); err != nil {
		return ep, "", "", err
	}
	image = ep.TSKImage
	if which == diskPlaso {
		image = ep.PlasoImage
	}
	if !h.imagePresent(ctx, bin, image) {
		return ep, bin, image, fmt.Errorf("%w (%s)", ErrDiskImageMissing, image)
	}
	return ep, bin, image, nil
}

// diskRun is one container invocation: a fixed entrypoint with arguments the
// caller has already vetted.
type diskRun struct {
	name       string
	image      string
	entrypoint string
	evidence   string
	tmpfs      string
	args       []string
}

// runArgs builds a hardened, networkless, read-only container invocation that
// mounts only the vetted evidence file.
func (h *diskHost) runArgs(ep DiskEndpoint, r diskRun) []string {
	args := []string{
		"run", "--rm", "--pull", "never",
		"--name", r.name,
		"--network", "none",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=" + r.tmpfs,
		"-e", "HOME=/tmp",
		"--memory", ep.Memory,
		"--cpus", ep.CPUs,
		"--pids-limit", "512",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		// SELinux denies an unlabelled bind mount, & relabelling would rewrite the evidence's xattrs.
		"--security-opt", "label=disable",
		"--label", managedContainerLabelKey + "=" + diskLabelValue,
		"--mount", "type=bind,src=" + r.evidence + ",dst=" + diskEvidenceMount + ",readonly",
		"--entrypoint", r.entrypoint,
		r.image,
	}
	return append(args, r.args...)
}

// runIn runs r & removes its container when the run is cut short.
func (h *diskHost) runIn(ctx context.Context, ep DiskEndpoint, bin string, r diskRun, timeout time.Duration) (scannerResult, error) {
	r.name = h.nextName()
	res, err := h.run(ctx, bin, withContainerUser(bin, h.runArgs(ep, r)), timeout)
	if err != nil && (errors.Is(err, ErrDiskTimeout) || ctx.Err() != nil) {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = h.inspect(cleanCtx, bin, "rm", "-f", r.name)
	}
	return res, err
}

func (h *diskHost) managed(ctx context.Context, bin string) ([]string, error) {
	out, err := h.inspect(ctx, bin, "ps", "--all", "--quiet", "--filter", "label="+managedContainerLabelKey+"="+diskLabelValue)
	if err != nil {
		return nil, fmt.Errorf("listing disk forensics containers: %w", err)
	}
	return strings.Fields(out), nil
}

// StopDisk removes any stray containers carrying sift-code's disk forensics label.
func StopDisk(ctx context.Context, ep DiskEndpoint) (int, error) {
	h := newDiskHost(".", ep)
	valid, err := h.validate()
	if err != nil {
		return 0, err
	}
	_, bin, err := h.runtime(valid)
	if err != nil {
		return 0, err
	}
	ids, err := h.managed(ctx, bin)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	if _, err := h.inspect(ctx, bin, append([]string{"rm", "-f"}, ids...)...); err != nil {
		return 0, fmt.Errorf("removing disk forensics containers: %w", err)
	}
	return len(ids), nil
}

// ProbeDisk reports the runtime, local image state, & resource limits without pulling or running anything.
func ProbeDisk(ctx context.Context, ep DiskEndpoint) DiskStatus {
	h := newDiskHost(".", ep)
	norm := h.normalized()
	st := DiskStatus{TSKImage: norm.TSKImage, PlasoImage: norm.PlasoImage, Memory: norm.Memory, CPUs: norm.CPUs}
	valid, err := h.validate()
	if err != nil {
		st.Err = err
		return st
	}
	name, path, err := h.runtime(valid)
	if err != nil {
		st.Err = err
		return st
	}
	st.Runtime = name
	st.TSKPresent = h.imagePresent(ctx, path, valid.TSKImage)
	st.PlasoPresent = h.imagePresent(ctx, path, valid.PlasoImage)
	return st
}

// PullDisk makes the Sleuth Kit & plaso images present on user command &
// returns the references it prepared. component narrows it to "sleuthkit" or
// "plaso"; the default Sleuth Kit image is built from the embedded recipe.
func PullDisk(ctx context.Context, ep DiskEndpoint, component string, stdout, stderr io.Writer) ([]string, error) {
	h := newDiskHost(".", ep)
	valid, err := h.validate()
	if err != nil {
		return nil, err
	}
	_, path, err := h.runtime(valid)
	if err != nil {
		return nil, err
	}
	var tskRecipe []byte
	if valid.TSKImage == DiskDefaultTSKImage {
		tskRecipe = sleuthkitRecipe
	}
	steps := []struct {
		name, image string
		recipe      []byte
	}{{"sleuthkit", valid.TSKImage, tskRecipe}, {"plaso", valid.PlasoImage, nil}}
	var pulled []string
	for _, s := range steps {
		if component != "" && component != s.name {
			continue
		}
		if err := buildOrPullImage(ctx, path, s.image, s.recipe, stdout, stderr); err != nil {
			return pulled, fmt.Errorf("%s: %w", s.name, err)
		}
		pulled = append(pulled, s.image)
	}
	if len(pulled) == 0 {
		return nil, fmt.Errorf("%w: component %q (use sleuthkit or plaso)", ErrDiskArgRejected, component)
	}
	return pulled, nil
}
