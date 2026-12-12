package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func carve(t *testing.T, root string, args map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(args)
	out, err := newFileCarveTool(root).Execute(context.Background(), raw)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

func pngWithAppendedZip() []byte {
	d := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
	d = append(d, []byte("....IHDR-pixels-would-be-here....")...)
	d = append(d, 0, 0, 0, 0)
	d = append(d, []byte("IEND")...)
	d = append(d, 0xae, 0x42, 0x60, 0x82)
	d = append(d, 'P', 'K', 3, 4)
	d = append(d, []byte("..secret.txt flag{appended_zip}")...)
	return d
}

func TestFileCarveFindsDataAppendedAfterPNG(t *testing.T) {
	root := testenv.TempDir(t)
	data := pngWithAppendedZip()
	if err := os.WriteFile(filepath.Join(root, "img.png"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	end := strings.Index(string(data), "IEND") + 8
	out := carve(t, root, map[string]any{"path": "img.png"})
	for _, want := range []string{
		"primary: PNG image",
		"ZIP entry (also docx/xlsx/jar/apk)  <-- embedded",
		"container end: PNG (IEND chunk + CRC)",
		"appended data: " + strconv.Itoa(len(data)-end) + " bytes",
		"starts as: ZIP archive",
		"flag{appended_zip}",
		"skip=" + strconv.Itoa(end),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

func TestFileCarveReportsNothingAppendedForACleanPDF(t *testing.T) {
	root := testenv.TempDir(t)
	os.WriteFile(filepath.Join(root, "clean.pdf"), []byte("%PDF-1.7\nobj\n%%EOF\n"), 0o600)
	os.WriteFile(filepath.Join(root, "tail.pdf"), []byte("%PDF-1.7\nobj\n%%EOF\nhidden-after-eof"), 0o600)
	if out := carve(t, root, map[string]any{"path": "clean.pdf"}); !strings.Contains(out, "appended data: none") {
		t.Fatalf("clean pdf:\n%s", out)
	}
	if out := carve(t, root, map[string]any{"path": "tail.pdf"}); !strings.Contains(out, "appended data: 16 bytes") || !strings.Contains(out, "hidden-after-eof") {
		t.Fatalf("tail pdf:\n%s", out)
	}
}

func TestFileCarveIgnoresLookalikeText(t *testing.T) {
	root := testenv.TempDir(t)
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("BZh is not bzip2 here, and MZ is not a PE either"), 0o600)
	out := carve(t, root, map[string]any{"path": "notes.txt"})
	if !strings.Contains(out, "embedded signatures (0 found)") {
		t.Fatalf("lookalikes reported:\n%s", out)
	}
}

func TestFileCarveHexdumpAndBounds(t *testing.T) {
	root := testenv.TempDir(t)
	os.WriteFile(filepath.Join(root, "b.bin"), []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 0o600)
	out := carve(t, root, map[string]any{"path": "b.bin", "op": "hexdump", "offset": 16, "length": 8})
	if !strings.Contains(out, "00000010  51 52 53 54 55 56 57 58") || !strings.Contains(out, "|QRSTUVWX|") {
		t.Fatalf("hexdump:\n%s", out)
	}
	for _, raw := range []string{`{"path":"b.bin","op":"hexdump","offset":99}`, `{"path":"../x"}`, `{"path":"b.bin","op":"extract"}`} {
		if _, err := newFileCarveTool(root).Execute(context.Background(), json.RawMessage(raw)); err == nil {
			t.Errorf("%s must be refused", raw)
		}
	}
}
