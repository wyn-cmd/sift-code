package sift

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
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
