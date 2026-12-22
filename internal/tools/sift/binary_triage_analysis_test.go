package sift

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestBinaryTriagePackerAndEntropySignals(t *testing.T) {
	root := testenv.TempDir(t)
	blob := append([]byte("UPX!UPX0"), []byte(strings.Repeat("A", 64))...)
	if err := os.WriteFile(filepath.Join(root, "packed.bin"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"packed.bin"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"packer/entropy:", "packer signatures: UPX", "entropy"} {
		if !strings.Contains(out, want) {
			t.Errorf("packer output lacks %q:\n%s", want, out)
		}
	}
	if hits := packerHits([]byte("xx UPX! yy .Themida zz")); len(hits) != 2 || hits[0] != "UPX" || hits[1] != "Themida" {
		t.Errorf("packerHits = %v", hits)
	}
}

func TestBinaryTriageROPCandidatesAreRawWindows(t *testing.T) {
	data := []byte{0x90, 0x90, 0xc3, 0x41, 0x5f, 0xc3}
	count, samples := scanROPCandidates(data)
	if count != 2 || len(samples) != 2 || samples[0].offset != 2 || samples[1].offset != 5 {
		t.Fatalf("scan = %d %+v", count, samples)
	}
	if got := samples[0].bytes; len(got) != 3 || got[2] != 0xc3 {
		t.Fatalf("sample bytes = %x", got)
	}

	root := testenv.TempDir(t)
	elf := make([]byte, 32)
	copy(elf, "\x7fELF")
	elf[4], elf[5] = 2, 1
	binary.LittleEndian.PutUint16(elf[18:20], 62) // EM_X86_64
	elf[24] = 0xc3
	if !isX86Binary(elf) {
		t.Fatal("x86-64 ELF header not recognised")
	}
	if err := os.WriteFile(filepath.Join(root, "sample.elf"), elf, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"sample.elf"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ROP candidates (x86/x86-64 raw byte scan") {
		t.Errorf("ROP candidates missing:\n%s", out)
	}

	binary.LittleEndian.PutUint16(elf[18:20], 183) // EM_AARCH64
	if isX86Binary(elf) {
		t.Fatal("aarch64 ELF header read as x86")
	}
}

func TestSniffMagicRecognisesWebAssembly(t *testing.T) {
	if got := sniffMagic([]byte("\x00asm\x01\x00\x00\x00")); got != "WebAssembly" {
		t.Fatalf("magic = %q", got)
	}
}

func TestBinaryTriageReportsGoBuildInfo(t *testing.T) {
	root := workspace(t)
	crossBuild(t, root, "linux", "amd64", "goapp")
	out := triage(t, root, "goapp")
	for _, want := range []string{"go build info:", "toolchain: go", "module: fixture", "GOOS=linux", "GOARCH=amd64"} {
		if !strings.Contains(out, want) {
			t.Errorf("Go build info lacks %q:\n%s", want, out)
		}
	}
	if got := renderGoBuildInfoForTest([]byte("not a go binary")); got != "" {
		t.Errorf("non-Go bytes produced build info: %q", got)
	}
}

func renderGoBuildInfoForTest(data []byte) string {
	var b strings.Builder
	renderGoBuildInfo(&b, data)
	return b.String()
}

func TestBinaryTriageReadsELFSectionsDepsAndCET(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		t.Skip("CET is x86-specific")
	}
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not on PATH")
	}
	root := workspace(t)
	src := filepath.Join(root, "main.c")
	if err := os.WriteFile(src, []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("gcc", "-O2", "-fcf-protection=full", "-o", filepath.Join(root, "native"), src).CombinedOutput(); err != nil {
		t.Skipf("cannot build a CET native ELF here: %v\n%s", err, out)
	}
	out := triage(t, root, "native")
	for _, want := range []string{"sections:", ".text", "entropy", "dynamic libraries (", "libc.so", "CET IBT:", "CET SHSTK:", "declared (indirect branch tracking)", "declared (shadow stack)", "ROP gadgets (x86-64 byte patterns in executable sections", "ROP candidates (x86-64 raw RET byte scan in executable sections"} {
		if !strings.Contains(out, want) {
			t.Errorf("ELF depth lacks %q:\n%s", want, out)
		}
	}
	// A GNU property note carrying IBT (bit 0) & SHSTK (bit 1).
	note := make([]byte, 12+4+16)
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], 16)
	binary.LittleEndian.PutUint32(note[8:12], 5)
	copy(note[12:16], "GNU\x00")
	binary.LittleEndian.PutUint32(note[16:20], 0xc0000002)
	binary.LittleEndian.PutUint32(note[20:24], 4)
	binary.LittleEndian.PutUint32(note[24:28], 3)
	if ibt, shstk := parseGNUPropertyNote(note, binary.LittleEndian, true); !ibt || !shstk {
		t.Errorf("CET note parsed ibt=%t shstk=%t, want both", ibt, shstk)
	}
	if ibt, shstk := parseGNUPropertyNote(note[:12], binary.LittleEndian, true); ibt || shstk {
		t.Errorf("bare note header produced CET flags")
	}
	binary.LittleEndian.PutUint32(note[4:8], 15)
	if ibt, shstk := parseGNUPropertyNote(note[:31], binary.LittleEndian, true); !ibt || !shstk {
		t.Errorf("unanchored descriptor tail parsed ibt=%t shstk=%t, want both", ibt, shstk)
	}
}

func TestROPGadgetsStayInExecutableRanges(t *testing.T) {
	data := make([]byte, 64)
	copy(data[4:], []byte{0x5f, 0xc3})        // outside the executable range
	copy(data[20:], []byte{0x5f, 0xc3})       // pop rdi; ret in .text
	copy(data[24:], []byte{0x0f, 0x05, 0xc3}) // syscall; ret in .text
	copy(data[36:], []byte{0x41, 0x5f, 0xc3}) // pop r15; ret in .text
	ranges := []byteRange{{16, 40}}
	gadgets := scanROPGadgets(data, ranges, true)
	byName := map[string]ropGadget{}
	for _, g := range gadgets {
		byName[g.name] = g
	}
	if g := byName["pop rdi; ret"]; g.count != 2 || len(g.offsets) != 2 || g.offsets[0] != 20 || g.offsets[1] != 37 {
		t.Errorf("pop rdi gadget = %+v, want 2 at 20 & 37 (41 5f c3 also contains 5f c3)", g)
	}
	if g := byName["pop r15; ret"]; g.count != 1 || len(g.offsets) != 1 || g.offsets[0] != 36 {
		t.Errorf("pop r15 gadget = %+v, want count 1 at 36", g)
	}
	if g := byName["syscall; ret"]; g.count != 1 || len(g.offsets) != 1 || g.offsets[0] != 24 {
		t.Errorf("syscall gadget = %+v, want count 1 at 24", g)
	}
	if count, _ := scanROPCandidatesIn(data, ranges); count != 3 {
		t.Errorf("executable RET windows = %d, want 3", count)
	}
	if count, _ := scanROPCandidatesIn(data, nil); count != 4 {
		t.Errorf("whole-file RET windows = %d, want 4", count)
	}
	if ranges := executableRanges([]byte("not a binary")); len(ranges) != 0 {
		t.Errorf("non-binary produced ranges: %+v", ranges)
	}
}
