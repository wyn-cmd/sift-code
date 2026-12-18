//go:build !windows

package cli

import "syscall"

func execUpdatedProcess(exe string, args, env []string) error {
	return syscall.Exec(exe, args, env)
}
