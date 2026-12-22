package sift

import (
	"bytes"
	"debug/macho"
	"fmt"
	"strings"
)

// Mach-O header flags & load commands that carry mitigations.
const (
	machoFlagPIE            = 0x200000
	machoFlagStackExec      = 0x20000
	machoFlagNoHeapExec     = 0x1000000
	machoLCCodeSignature    = 0x1d
	machoLCEncryptionInfo   = 0x21
	machoLCEncryptionInfo64 = 0x2c
	machoLCRPath            = 0x8000001c
	machoProtWrite          = 2
	machoExe                = 4
)

type machoFacts struct {
	arch       string
	typ        macho.Type
	flags      uint32
	signed     bool
	encrypted  bool
	rpaths     []string
	libs       []string
	imports    []string
	stripped   bool
	wxSegments []string
	sections   []sectionInfo
}

func machoMitigations(f machoFacts) []mitigation {
	canary := "absent"
	if hasAny(machoNames(f.imports), "__stack_chk_fail", "__stack_chk_guard") {
		canary = "present"
	}
	arc := "no"
	if hasAny(machoNames(f.imports), "objc_release", "objc_retain") {
		arc = "yes (Objective-C runtime in use)"
	}
	out := []mitigation{
		{"PIE", boolState(f.flags&machoFlagPIE != 0, "yes", "no (fixed load address)")},
		{"Stack canary", canary},
		{"Executable stack", boolState(f.flags&machoFlagStackExec != 0, "ALLOWED (MH_ALLOW_STACK_EXECUTION)", "no")},
		{"Heap execution", boolState(f.flags&machoFlagNoHeapExec != 0, "blocked (MH_NO_HEAP_EXECUTION)", "not blocked by header flag")},
		{"Code signature", boolState(f.signed, "present (not verified here)", "absent")},
		{"Encrypted (FairPlay)", boolState(f.encrypted, "yes (static analysis sees ciphertext)", "no")},
		{"Stripped", boolState(f.stripped, "yes", "no (has symbol table)")},
		{"ARC / ObjC runtime", arc},
	}
	if len(f.rpaths) > 0 {
		out = append(out, mitigation{"RPATH", strings.Join(f.rpaths, ", ")})
	}
	return out
}

// machoNames drops the leading underscore Mach-O adds to C symbols.
func machoNames(syms []string) []string {
	out := make([]string, len(syms))
	for i, s := range syms {
		out[i] = strings.TrimPrefix(s, "_")
	}
	return out
}

func renderMachO(b *strings.Builder, data []byte, maxSymbols int) bool {
	if ff, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		defer ff.Close()
		fmt.Fprintf(b, "format: Mach-O universal binary with %d architectures\n", len(ff.Arches))
		for _, a := range ff.Arches {
			renderMachOFile(b, a.File, maxSymbols)
		}
		return true
	}
	mf, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer mf.Close()
	renderMachOFile(b, mf, maxSymbols)
	return true
}

func renderMachOFile(b *strings.Builder, mf *macho.File, maxSymbols int) {
	f := extractMachOFacts(mf)
	fmt.Fprintf(b, "\nMach-O %s %s\n", f.arch, machoType(f.typ))
	b.WriteString("mitigations:\n")
	for _, m := range machoMitigations(f) {
		fmt.Fprintf(b, "  %-20s %s\n", m.name+":", m.state)
	}
	if len(f.libs) > 0 {
		fmt.Fprintf(b, "linked libraries (%d): %s\n", len(f.libs), strings.Join(capList(f.libs, 40), ", "))
	}
	renderSectionTable(b, f.sections)
	var unsafe, other []string
	for _, name := range machoNames(f.imports) {
		if why, ok := unsafeImports[name]; ok {
			unsafe = append(unsafe, fmt.Sprintf("%s (%s)", name, why))
		} else {
			other = append(other, name)
		}
	}
	writeSymGroup(b, "memory-unsafe imports", unsafe, maxSymbols)
	writeSymGroup(b, "other imports", other, maxSymbols)
	if len(f.wxSegments) > 0 {
		fmt.Fprintf(b, "\nW+X segments (writable & executable): %s\n", strings.Join(f.wxSegments, ", "))
	}
	if sum := machoSurface(f, unsafe); len(sum) > 0 {
		b.WriteString("\nattack surface (what the evidence suggests, not an exploit):\n")
		for _, s := range sum {
			fmt.Fprintf(b, "  - %s\n", s)
		}
	}
}

func machoSurface(f machoFacts, unsafe []string) []string {
	var out []string
	if f.flags&machoFlagPIE == 0 && f.typ == macho.TypeExec {
		out = append(out, "No PIE: the binary's own code sits at a fixed, known address.")
	}
	if f.flags&machoFlagStackExec != 0 {
		out = append(out, "The header allows an executable stack: bytes written to the stack can run as code.")
	}
	if len(f.wxSegments) > 0 {
		out = append(out, "A writable+executable segment: self-modifying code or an unpacking stub.")
	}
	if len(unsafe) > 0 && !hasAny(machoNames(f.imports), "__stack_chk_fail") {
		out = append(out, "Memory-unsafe imports with no stack canary: a stack buffer overflow is not detected on return.")
	}
	if !f.signed {
		out = append(out, "No code signature: on Apple silicon the kernel refuses unsigned arm64 code, so this was likely modified or built for another platform.")
	}
	if f.encrypted {
		out = append(out, "The image is FairPlay-encrypted: decrypt it from a running device before analysis.")
	}
	return out
}

func extractMachOFacts(mf *macho.File) machoFacts {
	f := machoFacts{arch: mf.Cpu.String(), typ: mf.Type, flags: mf.Flags, stripped: mf.Symtab == nil || len(mf.Symtab.Syms) == 0}
	segProt := map[string]uint32{}
	for _, l := range mf.Loads {
		if seg, ok := l.(*macho.Segment); ok {
			segProt[seg.Name] = seg.Prot
		}
	}
	for _, sec := range mf.Sections {
		entropy := 0.0
		if sec.Size > 0 {
			entropy = streamEntropy(sec.Open())
		}
		exe := sec.Flags&(machoSecPureInstructions|machoSecSomeInstructions) != 0 || sec.Name == "__text"
		f.sections = append(f.sections, sectionInfo{
			name: sec.Name, size: sec.Size, entropy: entropy,
			write: segProt[sec.Seg]&2 != 0, exe: exe,
		})
	}
	for _, l := range mf.Loads {
		if seg, ok := l.(*macho.Segment); ok && seg.Maxprot&machoProtWrite != 0 && seg.Maxprot&machoExe != 0 && seg.Prot&machoProtWrite != 0 && seg.Prot&machoExe != 0 {
			f.wxSegments = append(f.wxSegments, seg.Name)
		}
		raw := l.Raw()
		if len(raw) < 8 {
			continue
		}
		cmd := mf.ByteOrder.Uint32(raw)
		switch cmd {
		case machoLCCodeSignature:
			f.signed = true
		case machoLCEncryptionInfo, machoLCEncryptionInfo64:
			if len(raw) >= 20 && mf.ByteOrder.Uint32(raw[16:]) != 0 {
				f.encrypted = true
			}
		case machoLCRPath:
			if len(raw) > 12 {
				if off := int(mf.ByteOrder.Uint32(raw[8:])); off < len(raw) {
					f.rpaths = append(f.rpaths, strings.TrimRight(string(raw[off:]), "\x00"))
				}
			}
		}
	}
	f.libs, _ = mf.ImportedLibraries()
	f.imports, _ = mf.ImportedSymbols()
	return f
}

func machoType(t macho.Type) string {
	switch t {
	case macho.TypeExec:
		return "executable"
	case macho.TypeDylib:
		return "dynamic library"
	case macho.TypeBundle:
		return "bundle"
	case macho.TypeObj:
		return "object file"
	}
	return fmt.Sprintf("type %d", uint32(t))
}
