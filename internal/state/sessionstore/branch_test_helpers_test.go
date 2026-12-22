package sessionstore

import (
	"fmt"
	"strings"
)

func testEnsureBranchMeta(sessionPath string) (BranchMeta, error) {
	var out BranchMeta
	err := UpdateBranchMeta(sessionPath, false, func(m *BranchMeta) error {
		out = *m
		return nil
	})
	return out, err
}

func testSetSessionPinned(sessionPath string, pinned bool) error {
	return UpdateBranchMeta(sessionPath, false, func(m *BranchMeta) error {
		m.Pinned = pinned
		return nil
	})
}

func testMarkSessionInFlightTurn(sessionPath string, startMessageIndex int, preserveUser bool) error {
	_, err := BeginSessionInFlightTurn(sessionPath, startMessageIndex, preserveUser)
	return err
}

func testSetBranchModelPreserveUpdated(sessionPath, model string) error {
	if sessionPath == "" {
		return fmt.Errorf("empty session path")
	}
	return UpdateBranchMeta(sessionPath, false, func(m *BranchMeta) error {
		m.Model = strings.TrimSpace(model)
		return nil
	})
}
