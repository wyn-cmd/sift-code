package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/contract/tool"
)

func renderNumbered(start, count int, prefix string) string {
	var b strings.Builder
	maxLine := start + count - 1
	w := len(fmt.Sprint(maxLine))
	for i := range count {
		fmt.Fprintf(&b, "%*d→%s line %d\n", w, start+i, prefix, start+i)
	}
	return b.String()
}

func TestFileViewsRenderedSubrangeDedup(t *testing.T) {
	v := NewFileViews()
	path := filepath.Join(t.TempDir(), "sample.go")

	full := renderNumbered(1, 120, "unchanged")
	if v.CheckAndRecordRendered(path, 0, 2000, 1, full) {
		t.Fatal("first read must not be deduped")
	}

	// Sub-range with a different padding width (2 digits vs 3 digits) still dedups.
	sub := renderNumbered(10, 25, "unchanged")
	if !v.CheckAndRecordRendered(path, 9, 25, 1, sub) {
		t.Fatal("unchanged sub-range in same epoch should be deduped")
	}

	// A range extending past what was already seen is not deduped.
	extended := renderNumbered(110, 20, "unchanged")
	if v.CheckAndRecordRendered(path, 109, 20, 1, extended) {
		t.Fatal("range with unseen lines must not be deduped")
	}

	// New context epoch resets dedup.
	if v.CheckAndRecordRendered(path, 9, 25, 2, sub) {
		t.Fatal("sub-range in a new epoch must not be deduped")
	}

	// External modification invalidates stale line hashes in the same epoch.
	modified := renderNumbered(10, 25, "changed")
	if v.CheckAndRecordRendered(path, 9, 25, 2, modified) {
		t.Fatal("modified content must not be deduped")
	}
	// Earlier lines cached before the mismatch should have been dropped.
	if v.CheckAndRecordRendered(path, 0, 5, 2, renderNumbered(1, 5, "unchanged")) {
		t.Fatal("stale lines from before external modification should have been invalidated")
	}

	// saw() with different content also invalidates cached line hashes.
	v.saw(path, "v1")
	_ = v.CheckAndRecordRendered(path, 0, 5, 3, renderNumbered(1, 5, "v1"))
	v.saw(path, "v2")
	if v.CheckAndRecordRendered(path, 0, 5, 3, renderNumbered(1, 5, "v1")) {
		t.Fatal("saw() with new content should invalidate rendered line cache")
	}
}

func TestReadFileDedupsSmallFilesAndHonorsForce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "small.go")
	var content strings.Builder
	content.WriteString("package small\n\n")
	for i := range 30 {
		fmt.Fprintf(&content, "var item%d = \"value-%d\"\n", i, i)
	}
	if len(content.String()) <= readFileDedupMinBytes || len(content.String()) >= 2048 {
		t.Fatalf("fixture size %d should be between %d and 2048 bytes", len(content.String()), readFileDedupMinBytes)
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	rf := readFile{workDir: dir, views: NewFileViews()}
	ctx := tool.WithContextEpoch(context.Background(), 1)
	args, _ := json.Marshal(map[string]any{"path": "small.go"})

	first, err := rf.Execute(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(first, "is unchanged since your earlier read") {
		t.Fatalf("first read unexpectedly deduped: %q", first)
	}

	second, err := rf.Execute(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(second, "is unchanged since your earlier read") {
		t.Fatalf("second read of small file should be deduped, got: %q", second)
	}

	subArgs, _ := json.Marshal(map[string]any{"path": "small.go", "offset": 2, "limit": 20})
	sub, err := rf.Execute(ctx, subArgs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sub, "is unchanged since your earlier read") {
		t.Fatalf("overlapping sub-range read should be deduped, got: %q", sub)
	}

	forceArgs, _ := json.Marshal(map[string]any{"path": "small.go", "force": true})
	forced, err := rf.Execute(ctx, forceArgs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(forced, "is unchanged since your earlier read") {
		t.Fatalf("force=true must re-emit full content, got: %q", forced)
	}
}
