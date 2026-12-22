package sift

import (
	"context"
	"debug/macho"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// crossBuild compiles a tiny Go program for goos/goarch into the workspace, or skips when the toolchain cannot.
func crossBuild(t *testing.T, root, goos, goarch, out string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	src := testenv.TempDir(t)
	for name, body := range map[string]string{
		"go.mod":  "module fixture\n\ngo 1.21\n",
		"main.go": "package main\n\nimport \"os\"\n\nfunc main() { os.Exit(len(os.Args) - 1) }\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(root, out), ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	if outb, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot cross-build %s/%s here: %v\n%s", goos, goarch, err, outb)
	}
}

func triage(t *testing.T, root, path string) string {
	t.Helper()
	out, err := newBinaryTriageTool(root).Execute(context.Background(), json.RawMessage(`{"path":"`+path+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBinaryTriageReadsAWindowsPE(t *testing.T) {
	root := workspace(t)
	crossBuild(t, root, "windows", "amd64", "app.exe")
	out := triage(t, root, "app.exe")
	for _, want := range []string{"format: PE 64-bit x86-64 executable", "ASLR:", "DEP/NX:", "enabled", "CFG:", "Stack cookie (/GS):", "Authenticode:", "unsigned",
		"imported libraries", "kernel32.dll", "sections:", ".text", "entropy"} {
		if !strings.Contains(out, want) {
			t.Errorf("PE triage lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not an ELF") {
		t.Errorf("a PE was treated as unknown:\n%s", out)
	}
}

func TestBinaryTriageReadsAMachO(t *testing.T) {
	root := workspace(t)
	crossBuild(t, root, "darwin", "arm64", "app")
	out := triage(t, root, "app")
	for _, want := range []string{"Mach-O Cpu", "executable", "PIE:", "Stack canary:", "Code signature:", "linked libraries", "sections:", "__text", "entropy"} {
		if !strings.Contains(out, want) {
			t.Errorf("Mach-O triage lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "format: Mach-O 64 (not") {
		t.Errorf("a Mach-O was treated as unknown:\n%s", out)
	}
}

func TestCodeViewDebugPathReadsRSDSAndNB10(t *testing.T) {
	rsds := append([]byte("RSDS"), make([]byte, 20)...)
	rsds = append(rsds, []byte("C:\\build\\app.pdb\x00junk")...)
	if got := codeViewPath(rsds); got != "C:\\build\\app.pdb" {
		t.Errorf("RSDS path = %q", got)
	}
	nb10 := append([]byte("NB10"), make([]byte, 12)...)
	nb10 = append(nb10, []byte("\\\\server\\out.pdb\x00")...)
	if got := codeViewPath(nb10); got != "\\\\server\\out.pdb" {
		t.Errorf("NB10 path = %q", got)
	}
	for _, bad := range [][]byte{nil, []byte("RSDS"), []byte("RSDSshort"), []byte("XXXX" + strings.Repeat("a", 40))} {
		if got := codeViewPath(bad); got != "" {
			t.Errorf("codeViewPath(%q) = %q, want empty", bad, got)
		}
	}
}

func TestBinaryTriageReadsAUniversalMachO(t *testing.T) {
	root := workspace(t)
	crossBuild(t, root, "darwin", "arm64", "a")
	crossBuild(t, root, "darwin", "amd64", "b")
	fat := fatMachO(t, filepath.Join(root, "a"), filepath.Join(root, "b"))
	if err := os.WriteFile(filepath.Join(root, "fat"), fat, 0o600); err != nil {
		t.Fatal(err)
	}
	out := triage(t, root, "fat")
	if !strings.Contains(out, "universal binary with 2 architectures") || strings.Count(out, "mitigations:") != 2 {
		t.Errorf("universal triage:\n%s", out)
	}
}

// fatMachO assembles a universal binary from thin Mach-O files.
func fatMachO(t *testing.T, paths ...string) []byte {
	t.Helper()
	const align = 14
	type slice struct {
		cpu, sub uint32
		data     []byte
	}
	var slices []slice
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		mf, err := macho.NewFile(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		slices = append(slices, slice{uint32(mf.Cpu), mf.SubCpu, raw})
		mf.Close()
	}
	be := func(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	const unit = 1 << align
	out := append(be(0xcafebabe), be(uint32(len(slices)))...)
	offsets := make([]uint32, len(slices))
	next := uint32(unit)
	for i, s := range slices {
		offsets[i] = next
		next += (uint32(len(s.data)) + unit - 1) &^ (unit - 1)
		out = append(out, be(s.cpu)...)
		out = append(out, be(s.sub)...)
		out = append(out, be(offsets[i])...)
		out = append(out, be(uint32(len(s.data)))...)
		out = append(out, be(align)...)
	}
	for i, s := range slices {
		out = append(out, make([]byte, int(offsets[i])-len(out))...)
		out = append(out, s.data...)
	}
	return out
}

func TestPEMitigationsReadHeaderBitsNotNames(t *testing.T) {
	state := func(f peFacts, name string) string {
		for _, m := range peMitigations(f) {
			if m.name == name {
				return m.state
			}
		}
		return ""
	}
	hard := peFacts{is64: true, dllChars: peDynamicBase | peHighEntropyVA | peNXCompat | peGuardCF, hasCookie: true, signed: true}
	for name, want := range map[string]string{"ASLR": "yes (high-entropy 64-bit)", "DEP/NX": "enabled", "CFG": "enabled", "Stack cookie (/GS)": "present"} {
		if got := state(hard, name); got != want {
			t.Errorf("hardened %s = %q, want %q", name, got, want)
		}
	}
	weak := peFacts{fileChars: peRelocsStripped, dllChars: peDynamicBase}
	if got := state(weak, "ASLR"); !strings.Contains(got, "relocations are stripped") {
		t.Errorf("ASLR with stripped relocations = %q", got)
	}
	if got := state(weak, "DEP/NX"); !strings.HasPrefix(got, "disabled") {
		t.Errorf("DEP = %q", got)
	}
	if got := state(weak, "Stack cookie (/GS)"); !strings.HasPrefix(got, "absent") {
		t.Errorf("cookie = %q", got)
	}
}

func TestMachOMitigationsReadFlagsAndImports(t *testing.T) {
	state := func(f machoFacts, name string) string {
		for _, m := range machoMitigations(f) {
			if m.name == name {
				return m.state
			}
		}
		return ""
	}
	hard := machoFacts{flags: machoFlagPIE | machoFlagNoHeapExec, signed: true, imports: []string{"___stack_chk_fail", "_objc_release"}}
	if state(hard, "PIE") != "yes" || state(hard, "Stack canary") != "present" || !strings.HasPrefix(state(hard, "Code signature"), "present") {
		t.Errorf("hardened = %+v", machoMitigations(hard))
	}
	weak := machoFacts{flags: machoFlagStackExec, imports: []string{"_gets"}}
	if !strings.HasPrefix(state(weak, "PIE"), "no") || state(weak, "Stack canary") != "absent" || !strings.HasPrefix(state(weak, "Executable stack"), "ALLOWED") {
		t.Errorf("weak = %+v", machoMitigations(weak))
	}
}

func TestShannonEntropy(t *testing.T) {
	if shannon(nil) != 0 || shannon([]byte("aaaaaaaa")) != 0 {
		t.Error("a constant buffer has no entropy")
	}
	flat := make([]byte, 256*4)
	for i := range flat {
		flat[i] = byte(i)
	}
	if got := shannon(flat); got < 7.99 {
		t.Errorf("a uniform buffer = %.2f, want 8", got)
	}
}
