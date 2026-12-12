package sift

import (
	"context"
	"debug/elf"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func factsWith(mut func(*elfFacts)) elfFacts {
	f := elfFacts{
		class: elf.ELFCLASS64, machine: elf.EM_X86_64, etype: elf.ET_EXEC,
		progTypes: map[elf.ProgType]elf.ProgFlag{}, dynTags: map[elf.DynTag][]uint64{},
		hasSymtab: true,
	}
	mut(&f)
	return f
}

func mitState(f elfFacts, name string) string {
	for _, m := range mitigations(f) {
		if m.name == name {
			return m.state
		}
	}
	return ""
}

func TestMitigationsReadStructureNotNames(t *testing.T) {
	// A hardened dynamic executable: NX on, PIE, full RELRO, canary, fortified.
	hard := factsWith(func(f *elfFacts) {
		f.etype = elf.ET_DYN
		f.hasInterp = true
		f.progTypes[elf.PT_GNU_STACK] = elf.PF_R | elf.PF_W
		f.progTypes[elf.PT_GNU_RELRO] = elf.PF_R
		f.dynTags[elf.DT_FLAGS] = []uint64{uint64(elf.DF_BIND_NOW)}
		f.symbolNames = []string{"main", "__stack_chk_fail", "__printf_chk"}
	})
	for name, want := range map[string]string{"NX": "enabled", "PIE": "yes", "RELRO": "full", "Stack canary": "present"} {
		if got := mitState(hard, name); got != want {
			t.Errorf("hardened %s = %q, want %q", name, got, want)
		}
	}
	if !strings.HasPrefix(mitState(hard, "FORTIFY"), "yes") {
		t.Errorf("FORTIFY = %q", mitState(hard, "FORTIFY"))
	}

	// A classic vulnerable target: static EXEC, exec stack, no canary, no RELRO.
	weak := factsWith(func(f *elfFacts) {
		f.progTypes[elf.PT_GNU_STACK] = elf.PF_R | elf.PF_W | elf.PF_X
		f.symbolNames = []string{"main", "vuln"}
		f.imports = []string{"gets", "puts"}
	})
	if got := mitState(weak, "NX"); !strings.HasPrefix(got, "disabled") {
		t.Errorf("weak NX = %q", got)
	}
	for name, want := range map[string]string{"PIE": "no (fixed load address)", "RELRO": "none (GOT writable)", "Stack canary": "absent"} {
		if got := mitState(weak, name); got != want {
			t.Errorf("weak %s = %q, want %q", name, got, want)
		}
	}
	sum := surfaceSummary(weak, nil)
	joined := strings.Join(sum, "\n")
	for _, want := range []string{"gets() with no stack canary", "Executable stack", "No PIE", "symbol named \"vuln\""} {
		if !strings.Contains(joined, want) {
			t.Errorf("summary missing %q:\n%s", want, joined)
		}
	}
	// Partial RELRO when BIND_NOW is absent.
	partial := factsWith(func(f *elfFacts) { f.progTypes[elf.PT_GNU_RELRO] = elf.PF_R })
	if got := mitState(partial, "RELRO"); got != "partial" {
		t.Errorf("partial RELRO = %q", got)
	}
}

func TestBinaryTriageParsesARealELF(t *testing.T) {
	root := testenv.TempDir(t)
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Skipf("no /proc/self/exe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "sample"), self, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"sample"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"format: ELF 64-bit x86-64", "mitigations:", "NX", "PIE", "strings:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out[:min(len(out), 1200)])
		}
	}
}

func TestBinaryTriageFallsBackForNonELF(t *testing.T) {
	root := testenv.TempDir(t)
	png := append([]byte{0x89, 'P', 'N', 'G'}, []byte("CTF{not_really} plus some /bin/sh text here")...)
	if err := os.WriteFile(filepath.Join(root, "pic.png"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"pic.png","min_str":4}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "PNG image") || !strings.Contains(out, "flag-like") {
		t.Fatalf("non-ELF render:\n%s", out)
	}
	if _, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"../etc/passwd"}`)); err == nil {
		t.Fatal("a path outside the workspace must be refused")
	}
}
