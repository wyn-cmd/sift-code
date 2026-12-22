package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
)

func runViewTool(t *testing.T, tl interface {
	Execute(context.Context, json.RawMessage) (string, error)
}, args map[string]string) error {
	t.Helper()
	b, _ := json.Marshal(args)
	_, err := tl.Execute(context.Background(), b)
	return err
}

func TestFileViewsRefuseOnlyAnOverwriteOfSomethingElsesChange(t *testing.T) {
	dir := testenv.TempDir(t)
	path := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(path, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	views := NewFileViews()
	read := readFile{workDir: dir, views: views}
	edit := editFile{workDir: dir, views: views}
	write := writeFile{workDir: dir, views: views}

	if err := runViewTool(t, read, map[string]string{"path": path}); err != nil {
		t.Fatal(err)
	}
	if err := runViewTool(t, edit, map[string]string{"path": path, "old_string": "one", "new_string": "two"}); err != nil {
		t.Fatal(err)
	}
	if err := runViewTool(t, write, map[string]string{"path": path, "content": "three\n"}); err != nil {
		t.Fatalf("the agent's own edit was taken for an outside change: %v", err)
	}

	if err := os.WriteFile(path, []byte("someone else\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runViewTool(t, write, map[string]string{"path": path, "content": "four\n"})
	if !errors.Is(err, ErrFileChangedSinceSeen) {
		t.Fatalf("overwrite after an outside change: err = %v, want ErrFileChangedSinceSeen", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "someone else\n" {
		t.Fatalf("the outside change was lost: %q", got)
	}

	if err := runViewTool(t, read, map[string]string{"path": path}); err != nil {
		t.Fatal(err)
	}
	if err := runViewTool(t, write, map[string]string{"path": path, "content": "five\n"}); err != nil {
		t.Fatalf("after reading it again the write should go through: %v", err)
	}
}

func TestFileViewsLeaveUnseenFilesAndNilViewsAlone(t *testing.T) {
	dir := testenv.TempDir(t)
	path := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(path, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runViewTool(t, writeFile{workDir: dir, views: NewFileViews()}, map[string]string{"path": path, "content": "y\n"}); err != nil {
		t.Fatalf("a file the agent never saw holds nothing stale: %v", err)
	}
	if err := runViewTool(t, writeFile{workDir: dir}, map[string]string{"path": path, "content": "z\n"}); err != nil {
		t.Fatalf("with no views nothing is checked: %v", err)
	}
}

func TestReadFileDeduplicatesUnchangedLargeRereadUntilChangeOrEpoch(t *testing.T) {
	dir := testenv.TempDir(t)
	path := filepath.Join(dir, "large.txt")
	body := strings.Repeat("line of code for deduplication test\n", 100) // > 2048 bytes
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	views := NewFileViews()
	read := readFile{workDir: dir, views: views}
	args, _ := json.Marshal(map[string]any{"path": path})

	out1, err := read.Execute(tool.WithContextEpoch(context.Background(), 1), args)
	if err != nil || !strings.Contains(out1, "1→line of code") {
		t.Fatalf("first read failed: err=%v len=%d", err, len(out1))
	}
	// Second identical read in the same epoch returns a compact dedup pointer.
	out2, err := read.Execute(tool.WithContextEpoch(context.Background(), 1), args)
	if err != nil || !strings.Contains(out2, "unchanged since your earlier read") {
		t.Fatalf("second read was not deduplicated: err=%v out=%q", err, out2[:min(120, len(out2))])
	}
	// force=true re-emits full content.
	forceArgs, _ := json.Marshal(map[string]any{"path": path, "force": true})
	outForce, err := read.Execute(tool.WithContextEpoch(context.Background(), 1), forceArgs)
	if err != nil || !strings.Contains(outForce, "1→line of code") {
		t.Fatalf("force read did not re-emit content: err=%v", err)
	}
	// Compaction epoch advance re-emits full content.
	outEpoch2, err := read.Execute(tool.WithContextEpoch(context.Background(), 2), args)
	if err != nil || !strings.Contains(outEpoch2, "1→line of code") {
		t.Fatalf("post-compaction read did not re-emit content: err=%v", err)
	}
	// Modifying the file on disk re-emits full content even in the same epoch.
	if err := os.WriteFile(path, []byte(body+"extra line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outChanged, err := read.Execute(tool.WithContextEpoch(context.Background(), 2), args)
	if err != nil || !strings.Contains(outChanged, "extra line") {
		t.Fatalf("modified file read did not re-emit content: err=%v", err)
	}
}
