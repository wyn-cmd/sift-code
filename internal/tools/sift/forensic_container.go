package sift

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"reasonix/internal/base/proc"
)

const managedContainerLabelKey = "io.sift-code.managed"

var (
	containerMemoryRe = regexp.MustCompile(`^[1-9][0-9]{0,5}[kmgKMG]?$`)
	containerCPUsRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// managedContainerName returns a unique container name carrying prefix.
func managedContainerName(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// resolveEvidenceFile returns the real path of a non-empty regular file inside
// root. bad is the identity the caller gives a file that cannot be used.
func resolveEvidenceFile(root, rel string, bad error) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("%w: image path is required", bad)
	}
	abs, ok := resolveConfinedPath(root, rel)
	if !ok {
		return "", fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		rootReal = root
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%q: %w", rel, bad)
	}
	if _, ok := resolveConfinedPath(rootReal, realPath); !ok {
		return "", fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	if strings.ContainsAny(realPath, ",\r\n") {
		return "", fmt.Errorf("%q: %w (path cannot contain commas or newlines)", rel, bad)
	}
	info, err := os.Stat(realPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fmt.Errorf("%q: %w", rel, bad)
	}
	return realPath, nil
}

// findContainerRuntime picks the configured runtime, or the first of podman &
// docker on PATH, & answers none when there is no candidate.
func findContainerRuntime(lookPath func(string) (string, error), configured string, none error) (name, path string, err error) {
	candidates := []string{"podman", "docker"}
	if configured != "" {
		candidates = []string{configured}
	}
	for _, c := range candidates {
		if p, lookErr := lookPath(c); lookErr == nil {
			return c, p, nil
		}
	}
	return "", "", none
}

// runContainer runs one container invocation under a deadline & answers
// timedOut, not a bare context error, when the deadline expires.
func runContainer(ctx context.Context, bin string, args []string, timeout time.Duration, timedOut error) (scannerResult, error) {
	return runContainerEnv(ctx, bin, args, nil, timeout, timedOut)
}

// runContainerEnv is runContainer with extra variables in the runtime client's
// environment, which "-e NAME" hands to the container without the value ever
// appearing on a command line.
func runContainerEnv(ctx context.Context, bin string, args, env []string, timeout time.Duration, timedOut error) (scannerResult, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	proc.HideWindow(cmd)
	stdout := &capBuffer{max: scannerMaxStdout}
	stderr := &capBuffer{max: scannerMaxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := cmd.Run()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return scannerResult{}, fmt.Errorf("%s: %w after %s", bin, timedOut, timeout)
	}
	res := scannerResult{
		stdout:    stdout.buf.Bytes(),
		stderr:    strings.TrimSpace(stderr.buf.String()),
		truncated: stdout.cut,
	}
	var exitErr *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.exitCode = exitErr.ExitCode()
	default:
		return scannerResult{}, fmt.Errorf("%s: %w", bin, runErr)
	}
	return res, nil
}

// withContainerUser runs the contained process as the host user so an evidence
// file with a restrictive mode stays readable: rootless podman would otherwise
// give the image's user an unrelated host uid. Root needs no mapping.
func withContainerUser(bin string, args []string) []string {
	uid, gid := os.Getuid(), os.Getgid()
	if uid <= 0 || len(args) == 0 {
		return args
	}
	extra := []string{"--user", fmt.Sprintf("%d:%d", uid, gid)}
	if strings.TrimSuffix(filepath.Base(bin), ".exe") == "podman" {
		extra = append(extra, "--userns", "keep-id")
	}
	out := append([]string{args[0]}, extra...)
	return append(out, args[1:]...)
}

// buildOrPullImage makes image present: built from recipe when one is given,
// otherwise pulled.
func buildOrPullImage(ctx context.Context, bin, image string, recipe []byte, stdout, stderr io.Writer) error {
	args := []string{"pull", image}
	if recipe != nil {
		dir, err := os.MkdirTemp("", "sift-image-build-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, "Containerfile")
		if err := os.WriteFile(file, recipe, 0o644); err != nil {
			return err
		}
		args = []string{"build", "-t", image, "-f", file, dir}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	proc.HideWindow(cmd)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

// evidenceText renders up to max bytes of data: as text when it reads as text,
// otherwise as a hex dump.
func evidenceText(data []byte, max int) (text string, hex bool) {
	shown := data
	if len(shown) > max {
		shown = shown[:max]
	}
	if looksLikeText(shown) {
		return string(shown), false
	}
	var b strings.Builder
	for off := 0; off < len(shown); off += 16 {
		end := min(off+16, len(shown))
		fmt.Fprintf(&b, "%08x ", off)
		for i := off; i < off+16; i++ {
			if i < end {
				fmt.Fprintf(&b, " %02x", shown[i])
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString("  |")
		for _, c := range shown[off:end] {
			if c < 0x20 || c > 0x7e {
				c = '.'
			}
			b.WriteByte(c)
		}
		b.WriteString("|\n")
	}
	return b.String(), true
}

func looksLikeText(p []byte) bool {
	if len(p) == 0 || bytes.IndexByte(p, 0) >= 0 {
		return len(p) == 0
	}
	odd := 0
	for _, r := range string(p) {
		if r == '�' || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			odd++
		}
	}
	return odd*20 <= len(p)
}
