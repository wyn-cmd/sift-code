package config

import (
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
)

func credentialTestHome(t *testing.T) {
	t.Helper()
	home := testenv.TempDir(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
}
