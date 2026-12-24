package sift

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// FfufStatus is what the CLI reports about the local ffuf install.
type FfufStatus struct {
	Path, Version string
}

// ProbeFfuf finds ffuf & reads its version without sending traffic.
func ProbeFfuf(ctx context.Context) FfufStatus {
	path, err := exec.LookPath("ffuf")
	if err != nil {
		return FfufStatus{}
	}
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(vctx, path, "-V").CombinedOutput()
	return FfufStatus{Path: path, Version: strings.TrimPrefix(firstLine(string(out)), "ffuf version: ")}
}
