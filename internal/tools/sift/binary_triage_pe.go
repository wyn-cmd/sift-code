package sift

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// DllCharacteristics & FileHeader.Characteristics bits that carry mitigations.
const (
	peDynamicBase    = 0x0040
	peHighEntropyVA  = 0x0020
	peForceIntegrity = 0x0080
	peNXCompat       = 0x0100
	peNoSEH          = 0x0400
	peAppContainer   = 0x1000
	peGuardCF        = 0x4000
	peRelocsStripped = 0x0001
	peIsDLL          = 0x2000
	peDirLoadConfig  = 10
	peDirSecurity    = 4
	peDirCLR         = 14
	peDirDebug       = 6
)

type peFacts struct {
	machine      uint16
	fileChars    uint16
	dllChars     uint16
	is64         bool
	subsystem    uint16
	entryRVA     uint32
	imageBase    uint64
	timestamp    uint32
	hasCookie    bool
	signed       bool
	dotnet       bool
	debugPath    string
	sections     []peSection
	imports      []string
	overlayBytes int
}

type peSection struct {
	name       string
	rawSize    uint32
	entropy    float64
	write, exe bool
}

func peMitigations(f peFacts) []mitigation {
	aslr := "no (fixed image base)"
	switch {
	case f.dllChars&peDynamicBase != 0 && f.fileChars&peRelocsStripped != 0:
		aslr = "flag set but relocations are stripped, so the image cannot move"
	case f.dllChars&peDynamicBase != 0 && f.dllChars&peHighEntropyVA != 0:
		aslr = "yes (high-entropy 64-bit)"
	case f.dllChars&peDynamicBase != 0:
		aslr = "yes"
	}
	seh := "SEH handlers are not restricted"
	if f.dllChars&peNoSEH != 0 {
		seh = "yes (no SEH)"
	} else if f.is64 {
		seh = "n/a (x64 uses table-based unwinding)"
	}
	out := []mitigation{
		{"ASLR", aslr},
		{"DEP/NX", boolState(f.dllChars&peNXCompat != 0, "enabled", "disabled (NX_COMPAT not set)")},
		{"CFG", boolState(f.dllChars&peGuardCF != 0, "enabled", "no")},
		{"Stack cookie (/GS)", boolState(f.hasCookie, "present", "absent (no security cookie in load config)")},
		{"No-SEH", seh},
		{"Force integrity", boolState(f.dllChars&peForceIntegrity != 0, "yes (signature enforced at load)", "no")},
		{"AppContainer", boolState(f.dllChars&peAppContainer != 0, "yes", "no")},
		{"Authenticode", boolState(f.signed, "signature present (not verified here)", "unsigned")},
	}
	return out
}

// peAPIs maps imported Windows APIs that commonly matter in triage to what they enable.
var peAPIs = map[string]string{
	"virtualalloc": "memory allocation (shellcode staging)", "virtualallocex": "remote memory allocation (process injection)",
	"virtualprotect": "changes memory protection (can make memory executable)", "writeprocessmemory": "writes another process (injection)",
	"readprocessmemory": "reads another process", "createremotethread": "runs code in another process (injection)",
	"ntcreatethreadex": "runs code in another process (injection)", "queueuserapc": "APC injection",
	"setthreadcontext": "thread hijacking", "openprocess": "opens another process", "loadlibrarya": "dynamic DLL loading",
	"loadlibraryw": "dynamic DLL loading", "getprocaddress": "dynamic API resolution (hides imports)",
	"winexec": "command execution", "shellexecutea": "command execution", "shellexecutew": "command execution",
	"createprocessa": "process creation", "createprocessw": "process creation", "urldownloadtofilea": "downloads a file",
	"urldownloadtofilew": "downloads a file", "internetopena": "network access (WinInet)", "internetopenw": "network access (WinInet)",
	"internetopenurla": "network access (WinInet)", "winhttpopen": "network access (WinHTTP)", "wsastartup": "network sockets",
	"isdebuggerpresent": "anti-debugging", "checkremotedebuggerpresent": "anti-debugging", "regsetvalueexa": "registry persistence",
	"regsetvalueexw": "registry persistence", "regcreatekeyexw": "registry writes", "createservicea": "service persistence",
	"createservicew": "service persistence", "adjusttokenprivileges": "privilege changes", "cryptencrypt": "crypto API (ransomware or C2 traffic)",
	"strcpy": "no bounds", "lstrcpya": "no bounds", "lstrcpyw": "no bounds", "wcscpy": "no bounds", "sprintf": "no bounds",
	"gets": "unbounded read", "system": "command execution",
}

var peSuspectSections = []string{"upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".petite", ".nsp0", ".nsp1", "mpress1", "mpress2", ".enigma1"}

func renderPE(b *strings.Builder, data []byte, maxSymbols int) bool {
	pf, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer pf.Close()
	f := extractPEFacts(pf, data)
	kind := "executable"
	if f.fileChars&peIsDLL != 0 {
		kind = "DLL"
	}
	fmt.Fprintf(b, "format: PE %s %s %s, subsystem %s, entry RVA 0x%x, image base 0x%x\n", peBits(f.is64), peMachine(f.machine), kind, peSubsystem(f.subsystem), f.entryRVA, f.imageBase)
	if f.timestamp != 0 {
		fmt.Fprintf(b, "compile timestamp: %s (set by the builder, often forged or zeroed)\n", time.Unix(int64(f.timestamp), 0).UTC().Format("2006-01-02 15:04:05"))
	}
	if f.debugPath != "" {
		fmt.Fprintf(b, "debug PDB: %s\n", f.debugPath)
	}
	if f.dotnet {
		b.WriteString("runtime: .NET assembly (managed code; decompile the IL rather than reading machine code)\n")
	}
	b.WriteString("\nmitigations:\n")
	for _, m := range peMitigations(f) {
		fmt.Fprintf(b, "  %-19s %s\n", m.name+":", m.state)
	}

	var flagged, other []string
	for _, imp := range f.imports {
		name, dll, _ := strings.Cut(imp, ":")
		if why, ok := peAPIs[strings.ToLower(name)]; ok {
			flagged = append(flagged, fmt.Sprintf("%s (%s) [%s]", name, why, dll))
		} else {
			other = append(other, name+" ["+dll+"]")
		}
	}
	if libs := peLibraries(f.imports); len(libs) > 0 {
		fmt.Fprintf(b, "\nimported libraries (%d): %s\n", len(libs), strings.Join(capList(libs, 40), ", "))
	}
	if len(flagged) > 0 {
		b.WriteString("\nnotable imports:\n")
		for _, s := range capList(flagged, maxSymbols) {
			fmt.Fprintf(b, "  - %s\n", s)
		}
	}
	writeSymGroup(b, "other imports", other, maxSymbols)

	var packed, wx []string
	b.WriteString("\nsections:\n")
	for _, s := range f.sections {
		note := ""
		switch {
		case s.write && s.exe:
			wx = append(wx, s.name)
			note = " W+X"
		case containsFold(peSuspectSections, s.name):
			packed = append(packed, s.name)
			note = " packer-style name"
		case s.entropy > 7.0 && s.rawSize > 1024:
			packed = append(packed, s.name)
			note = " high entropy"
		}
		fmt.Fprintf(b, "  %-10s raw %8d bytes, entropy %.2f%s\n", s.name, s.rawSize, s.entropy, note)
	}
	if f.overlayBytes > 0 {
		fmt.Fprintf(b, "overlay: %d bytes after the last section (not covered by the section table; installers, droppers & appended payloads live here)\n", f.overlayBytes)
	}
	if sum := peSurface(f, flagged, packed, wx); len(sum) > 0 {
		b.WriteString("\nattack surface (what the evidence suggests, not an exploit):\n")
		for _, s := range sum {
			fmt.Fprintf(b, "  - %s\n", s)
		}
	}
	return true
}

// peLibraries lists the DLLs named by "api:dll" import entries, once each, in first-use order.
func peLibraries(imports []string) []string {
	var libs []string
	seen := map[string]bool{}
	for _, imp := range imports {
		if _, dll, ok := strings.Cut(imp, ":"); ok && !seen[dll] {
			seen[dll] = true
			libs = append(libs, dll)
		}
	}
	return libs
}

func peSurface(f peFacts, flagged, packed, wx []string) []string {
	var out []string
	if f.dllChars&peNXCompat == 0 {
		out = append(out, "DEP is off: bytes written to the stack or heap can run as code.")
	}
	if f.dllChars&peDynamicBase == 0 || f.fileChars&peRelocsStripped != 0 {
		out = append(out, "No usable ASLR: the image loads at a known address, so its code & data addresses are predictable.")
	}
	if !f.hasCookie {
		out = append(out, "No stack cookie: a stack buffer overflow is not detected on return.")
	}
	if len(wx) > 0 {
		out = append(out, "Writable+executable section(s) "+strings.Join(wx, ", ")+": self-modifying code or an unpacking stub.")
	}
	if len(packed) > 0 {
		out = append(out, "Section(s) "+strings.Join(packed, ", ")+" look packed or encrypted; static strings & imports understate what the program does.")
	}
	injection := 0
	for _, s := range flagged {
		for _, k := range []string{"injection", "hijacking", "APC"} {
			if strings.Contains(s, k) {
				injection++
				break
			}
		}
	}
	if injection > 0 {
		out = append(out, "Imports for process injection are present; check what it opens & writes.")
	}
	if len(f.imports) < 10 && !f.dotnet {
		out = append(out, "Very few imports: it may resolve APIs at run time (GetProcAddress) or be packed.")
	}
	return out
}

func extractPEFacts(pf *pe.File, data []byte) peFacts {
	f := peFacts{machine: pf.Machine, fileChars: pf.Characteristics, timestamp: pf.TimeDateStamp}
	var dirs [16]pe.DataDirectory
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		f.is64, f.dllChars, f.subsystem, f.entryRVA, f.imageBase, dirs = true, oh.DllCharacteristics, oh.Subsystem, oh.AddressOfEntryPoint, oh.ImageBase, oh.DataDirectory
	case *pe.OptionalHeader32:
		f.dllChars, f.subsystem, f.entryRVA, f.imageBase, dirs = oh.DllCharacteristics, oh.Subsystem, oh.AddressOfEntryPoint, uint64(oh.ImageBase), oh.DataDirectory
	}
	f.signed = dirs[peDirSecurity].Size > 0
	f.dotnet = dirs[peDirCLR].Size > 0
	f.debugPath = peDebugPath(pf, data, dirs[peDirDebug])
	f.hasCookie = peSecurityCookie(pf, data, dirs[peDirLoadConfig], f.is64)
	if imps, err := pf.ImportedSymbols(); err == nil {
		f.imports = imps
	}
	end := uint32(0)
	for _, s := range pf.Sections {
		name := strings.TrimRight(s.Name, "\x00")
		raw := sectionBytes(data, s.Offset, s.Size)
		f.sections = append(f.sections, peSection{
			name: name, rawSize: s.Size, entropy: shannon(raw),
			write: s.Characteristics&0x80000000 != 0, exe: s.Characteristics&0x20000000 != 0,
		})
		end = max(end, s.Offset+s.Size)
	}
	if over := len(data) - int(end); over > 0 {
		if f.signed {
			over -= int(dirs[peDirSecurity].Size)
		}
		f.overlayBytes = max(over, 0)
	}
	return f
}

// peDebugPath reads the CodeView PDB path from the debug data directory.
func peDebugPath(pf *pe.File, data []byte, dir pe.DataDirectory) string {
	if dir.VirtualAddress == 0 || dir.Size < 28 {
		return ""
	}
	off, ok := rvaOffset(pf, dir.VirtualAddress)
	if !ok {
		return ""
	}
	limit := min(off+int(dir.Size), len(data))
	for pos := off; pos+28 <= limit; pos += 28 {
		typ := binary.LittleEndian.Uint32(data[pos+12 : pos+16])
		size := binary.LittleEndian.Uint32(data[pos+16 : pos+20])
		raw := binary.LittleEndian.Uint32(data[pos+24 : pos+28])
		if typ != 2 || size == 0 || uint64(raw)+uint64(size) > uint64(len(data)) {
			continue
		}
		if p := codeViewPath(data[int(raw) : int(raw)+int(size)]); p != "" {
			return p
		}
	}
	return ""
}

func codeViewPath(d []byte) string {
	switch {
	case bytes.HasPrefix(d, []byte("RSDS")) && len(d) > 24:
		return cleanDebugPath(d[24:])
	case bytes.HasPrefix(d, []byte("NB10")) && len(d) > 16:
		return cleanDebugPath(d[16:])
	}
	return ""
}

func cleanDebugPath(raw []byte) string {
	raw = bytes.ToValidUTF8(raw, nil)
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return oneLine(string(raw), 200)
}

// peSecurityCookie reads the load-config directory's SecurityCookie pointer,
// the field the /GS runtime initialises; zero or a short directory means none.
func peSecurityCookie(pf *pe.File, data []byte, dir pe.DataDirectory, is64 bool) bool {
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return false
	}
	off, ok := rvaOffset(pf, dir.VirtualAddress)
	if !ok {
		return false
	}
	field, width := 0x3c, 4
	if is64 {
		field, width = 0x58, 8
	}
	if int(dir.Size) < field+width || off+field+width > len(data) {
		return false
	}
	raw := data[off+field : off+field+width]
	if is64 {
		return binary.LittleEndian.Uint64(raw) != 0
	}
	return binary.LittleEndian.Uint32(raw) != 0
}

func rvaOffset(pf *pe.File, rva uint32) (int, bool) {
	for _, s := range pf.Sections {
		span := max(s.VirtualSize, s.Size)
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+span {
			return int(s.Offset + (rva - s.VirtualAddress)), true
		}
	}
	return 0, false
}

func sectionBytes(data []byte, off, size uint32) []byte {
	if int(off) >= len(data) {
		return nil
	}
	end := min(int(off)+int(size), len(data))
	return data[off:end]
}

func shannon(b []byte) float64 { return byteEntropy(b) }

func containsFold(list []string, s string) bool {
	s = strings.ToLower(s)
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func peBits(is64 bool) string { return boolState(is64, "64-bit", "32-bit") }

func peMachine(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm"
	}
	return fmt.Sprintf("machine 0x%x", m)
}

func peSubsystem(s uint16) string {
	switch s {
	case pe.IMAGE_SUBSYSTEM_WINDOWS_GUI:
		return "GUI"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CUI:
		return "console"
	case pe.IMAGE_SUBSYSTEM_EFI_APPLICATION:
		return "EFI application"
	case pe.IMAGE_SUBSYSTEM_NATIVE:
		return "native (driver)"
	}
	return fmt.Sprintf("%d", s)
}
