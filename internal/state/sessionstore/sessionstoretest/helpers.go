// Package sessionstoretest holds test-only conveniences over sessionstore's
// exported metadata API so cross-package tests do not keep dead exports alive.
package sessionstoretest

import (
	"fmt"
	"strings"

	"reasonix/internal/state/sessionstore"
)

// EnsureBranchMeta creates the branch sidecar when missing & returns it.
func EnsureBranchMeta(sessionPath string) (sessionstore.BranchMeta, error) {
	var out sessionstore.BranchMeta
	err := sessionstore.UpdateBranchMeta(sessionPath, false, func(m *sessionstore.BranchMeta) error {
		out = *m
		return nil
	})
	return out, err
}

// SetSessionPinned marks a conversation automatic archiving must leave alone.
func SetSessionPinned(sessionPath string, pinned bool) error {
	return sessionstore.UpdateBranchMeta(sessionPath, false, func(m *sessionstore.BranchMeta) error {
		m.Pinned = pinned
		return nil
	})
}

// MarkSessionInFlightTurn writes a new in-flight marker & discards the id.
func MarkSessionInFlightTurn(sessionPath string, startMessageIndex int, preserveUser bool) error {
	_, err := sessionstore.BeginSessionInFlightTurn(sessionPath, startMessageIndex, preserveUser)
	return err
}

// SetBranchModelPreserveUpdated stores the model ref without bumping activity.
func SetBranchModelPreserveUpdated(sessionPath, model string) error {
	if sessionPath == "" {
		return fmt.Errorf("empty session path")
	}
	return sessionstore.UpdateBranchMeta(sessionPath, false, func(m *sessionstore.BranchMeta) error {
		m.Model = strings.TrimSpace(model)
		return nil
	})
}
