package workspacelease

import (
	"errors"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestClaimAttemptAndProbeDoNotRetainPartialClaims(t *testing.T) {
	root, locks := testenv.TempDir(t), testenv.TempDir(t)
	paths := []string{filepath.Join(root, "a")}
	if _, err := probeClaimPaths(root, locks, paths); err != nil {
		t.Fatal(err)
	}
	first, _, err := tryClaimPaths(root, locks, "first", paths)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	for _, probe := range []bool{false, true} {
		var conflict *ConflictError
		if probe {
			conflict, err = probeClaimPaths(root, locks, paths)
		} else {
			_, conflict, err = tryClaimPaths(root, locks, "second", paths)
		}
		if !errors.Is(err, ErrClaimBusy) || conflict == nil || conflict.SessionID != "first" {
			t.Fatalf("missing immediate conflict: %+v %v", conflict, err)
		}
	}
	first()
	second, _, err := tryClaimPaths(root, locks, "second", paths)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	first()
	if conflict, err := probeClaimPaths(root, locks, paths); !errors.Is(err, ErrClaimBusy) || conflict.SessionID != "second" {
		t.Fatalf("old release cleared a new claim: %+v %v", conflict, err)
	}
	if _, _, err := tryClaimPaths(root, locks, "invalid", nil); !errors.Is(err, ErrInvalidClaim) {
		t.Fatal(err)
	}
}

func TestClaimAttemptHonorsLegacyWholeWorkspaceLock(t *testing.T) {
	root, locks := testenv.TempDir(t), testenv.TempDir(t)
	o, err := New(root, locks, nil)
	if err != nil {
		t.Fatal(err)
	}
	release, err := tryLockFile(o.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, _, err := tryClaimPaths(root, locks, "new", []string{filepath.Join(root, "file")}); !errors.Is(err, ErrClaimBusy) {
		t.Fatalf("bypassed old exclusive lock: %v", err)
	}
}
