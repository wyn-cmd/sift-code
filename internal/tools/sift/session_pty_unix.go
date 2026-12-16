//go:build !windows

package sift

import (
	"os"
	"os/exec"

	"github.com/creack/pty"

	"reasonix/internal/base/proc"
)

type unixSessionTTY struct{ f *os.File }

func (u *unixSessionTTY) Read(p []byte) (int, error)  { return u.f.Read(p) }
func (u *unixSessionTTY) Write(p []byte) (int, error) { return u.f.Write(p) }
func (u *unixSessionTTY) Close() error                { return u.f.Close() }

// startSessionTTY opens a pseudo-terminal and starts cmd with it as stdin/stdout/stderr.
func startSessionTTY(cmd *exec.Cmd, cols, rows int) (sessionTTY, error) {
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		return nil, err
	}
	return &unixSessionTTY{f: f}, nil
}

func killSessionProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	proc.KillTree(cmd)
	_ = cmd.Process.Kill()
}
