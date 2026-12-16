//go:build windows

package sift

import "os/exec"

func startSessionTTY(*exec.Cmd, int, int) (sessionTTY, error) {
	return nil, ErrSessionUnsupported
}

func killSessionProcess(*exec.Cmd) {}
