package serve

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// revealFolder starts the platform's file manager and does not wait for it:
// explorer.exe exits non-zero even when the window opened.
var revealFolder = func(dir string) error {
	cmd := folderCommand(dir)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// folderCommand names explorer.exe by its %SystemRoot% path: a launch
// environment can hand Studio a PATH without that directory.
func folderCommand(dir string) *exec.Cmd {
	switch runtime.GOOS {
	case "windows":
		explorer := "explorer.exe"
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = os.Getenv("windir")
		}
		if root != "" {
			explorer = filepath.Join(root, "explorer.exe")
		}
		return exec.Command(explorer, dir)
	case "darwin":
		return exec.Command("open", dir)
	default:
		return exec.Command("xdg-open", dir)
	}
}
