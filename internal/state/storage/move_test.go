package storage

import (
	"path/filepath"
	"testing"
)

func seedState(t *testing.T, home string) {
	t.Helper()
	write(t, filepath.Join(home, "sessions", "a.jsonl"), 4096)
	write(t, filepath.Join(home, "sessions", "a.events.jsonl"), 2048)
	write(t, filepath.Join(home, "archive", "old.jsonl"), 1024)
}
