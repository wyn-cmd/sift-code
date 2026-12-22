package sift

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// binaryTriageTool is static, read-only reverse-engineering triage: it parses a
// workspace binary natively (no subprocess, never runs it) & explains its
// attack surface. ELF, PE & Mach-O are parsed in full; other files get magic & strings.
type binaryTriageTool struct{ root string }

func newBinaryTriageTool(root string) *binaryTriageTool { return &binaryTriageTool{root: root} }

func (t *binaryTriageTool) Name() string   { return "binary_triage" }
func (t *binaryTriageTool) ReadOnly() bool { return true }
func (t *binaryTriageTool) Description() string {
	return "Static reverse-engineering triage of a workspace binary, parsed natively & never executed. Covers ELF (mitigations including x86 CET IBT/SHSTK, dynamic libraries, compiler comment, sections with per-section entropy, W+X, symbols & imports), Windows PE (ASLR, DEP, CFG, /GS cookie, signing, imports of injection & execution APIs, packed sections, overlay, debug PDB path), & Mach-O thin/universal (PIE, canary, code signature, encryption, linked libraries, W+X segments, sections). For all binaries: Go build info (toolchain, module, build settings, VCS, module dependency versions), whole-file entropy, known packer signatures, & memory-unsafe imports. ELF/Mach-O also list sections & strings bucketed (flag-like, format, paths, commands), with a factual attack-surface summary naming the vulnerability classes the evidence suggests. x86/x86-64 binaries get decoded common ROP gadget patterns & raw RET candidate windows restricted to executable sections, with file offsets (pattern matches, not full disassembly). Other files get magic detection (including WebAssembly) & strings. Use for CTF rev/pwn triage, firmware & malware static analysis, & dependency-version CVE lookup; it explains the surface, it does not exploit it."
}

func (t *binaryTriageTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative binary to analyse." },
    "min_str": { "type": "integer", "description": "Minimum printable run length for strings (default 6, min 4, max 32)." },
    "max_strings": { "type": "integer", "description": "Strings to list per bucket (default 40, max 400)." },
    "max_symbols": { "type": "integer", "description": "Symbols to list per group (default 120, max 2000)." }
  }
}`)
}

const binaryTriageMaxBytes = 128 << 20

func (t *binaryTriageTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Path       string `json:"path"`
		MinStr     int    `json:"min_str"`
		MaxStrings int    `json:"max_strings"`
		MaxSymbols int    `json:"max_symbols"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("binary_triage: invalid args: %w", err)
	}
	rel, err := scannerHost{root: t.root}.confine(args.Path, "")
	if err != nil {
		return "", fmt.Errorf("binary_triage: %w", err)
	}
	abs := filepath.Join(t.root, rel)
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("binary_triage: %w", err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("binary_triage: %q is a directory; name a file", rel)
	}
	f, err := os.Open(abs)
	if err != nil {
		return "", fmt.Errorf("binary_triage: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, binaryTriageMaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("binary_triage: %w", err)
	}
	capped := len(data) > binaryTriageMaxBytes
	if capped {
		data = data[:binaryTriageMaxBytes]
	}
	minStr := max(clampCount(args.MinStr, 6, 32), 4)
	maxStrings := clampCount(args.MaxStrings, 40, 400)
	maxSymbols := clampCount(args.MaxSymbols, 120, 2000)

	var b strings.Builder
	fmt.Fprintf(&b, "binary_triage: %s (%d bytes)\n", rel, info.Size())
	if capped {
		fmt.Fprintf(&b, "note: only the first %d bytes were read\n", binaryTriageMaxBytes)
	}
	if ef, elfErr := elf.NewFile(bytes.NewReader(data)); elfErr == nil {
		renderELF(&b, ef, maxSymbols)
		ef.Close()
	} else if !renderPE(&b, data, maxSymbols) && !renderMachO(&b, data, maxSymbols) {
		fmt.Fprintf(&b, "format: %s (not an ELF, PE or Mach-O: %v)\n", sniffMagic(data), elfErr)
	}
	renderFileHeuristics(&b, data)
	renderGoBuildInfo(&b, data)
	if bits := x86Bits(data); bits != 0 {
		renderROPCandidatesIn(&b, data, executableRanges(data), bits == 64)
	}
	renderStrings(&b, data, minStr, maxStrings)
	return capRender(b.String()), nil
}

type sectionInfo struct {
	name       string
	size       uint64
	entropy    float64
	write, exe bool
}

type elfFacts struct {
	class       elf.Class
	machine     elf.Machine
	etype       elf.Type
	entry       uint64
	hasInterp   bool
	interp      string
	progTypes   map[elf.ProgType]elf.ProgFlag
	dynTags     map[elf.DynTag][]uint64
	runpath     string
	needed      []string
	comment     string
	cetIBT      bool
	cetSHSTK    bool
	symbolNames []string
	imports     []string
	bytesText   []byte
	hasSymtab   bool
	sections    []sectionInfo
}

func extractFacts(ef *elf.File) elfFacts {
	f := elfFacts{
		class: ef.Class, machine: ef.Machine, etype: ef.Type, entry: ef.Entry,
		progTypes: map[elf.ProgType]elf.ProgFlag{}, dynTags: map[elf.DynTag][]uint64{},
	}
	for _, p := range ef.Progs {
		f.progTypes[p.Type] |= p.Flags
		if p.Type == elf.PT_INTERP && p.Filesz > 0 {
			s := make([]byte, p.Filesz)
			if _, err := p.ReadAt(s, 0); err == nil {
				f.hasInterp = true
				f.interp = strings.TrimRight(string(s), "\x00")
			}
		}
	}
	for _, tag := range []elf.DynTag{elf.DT_FLAGS, elf.DT_FLAGS_1, elf.DT_BIND_NOW} {
		if v, err := ef.DynValue(tag); err == nil && len(v) > 0 {
			f.dynTags[tag] = v
		}
	}
	if rp, err := ef.DynString(elf.DT_RUNPATH); err == nil && len(rp) > 0 {
		f.runpath = rp[0]
	} else if rp, err := ef.DynString(elf.DT_RPATH); err == nil && len(rp) > 0 {
		f.runpath = rp[0]
	}
	if needed, err := ef.DynString(elf.DT_NEEDED); err == nil {
		f.needed = needed
	}
	if sec := ef.Section(".comment"); sec != nil {
		if d, err := sec.Data(); err == nil {
			f.comment = oneLine(strings.Join(strings.Split(string(d), "\x00"), " "), 200)
		}
	}
	f.cetIBT, f.cetSHSTK = elfCET(ef)
	seen := map[string]bool{}
	if syms, err := ef.Symbols(); err == nil {
		f.hasSymtab = true
		for _, s := range syms {
			if s.Name != "" && !seen[s.Name] {
				seen[s.Name] = true
				f.symbolNames = append(f.symbolNames, s.Name)
			}
		}
	}
	if syms, err := ef.DynamicSymbols(); err == nil {
		for _, s := range syms {
			if s.Name != "" && !seen[s.Name] {
				seen[s.Name] = true
				f.symbolNames = append(f.symbolNames, s.Name)
			}
		}
	}
	if imp, err := ef.ImportedSymbols(); err == nil {
		for _, s := range imp {
			f.imports = append(f.imports, s.Name)
		}
	}
	for _, s := range ef.Sections {
		info := sectionInfo{
			name: s.Name, size: s.Size,
			write: s.Flags&elf.SHF_WRITE != 0, exe: s.Flags&elf.SHF_EXECINSTR != 0,
		}
		if s.Type != elf.SHT_NOBITS {
			info.entropy = elfSectionEntropy(s)
		}
		f.sections = append(f.sections, info)
	}
	if sec := ef.Section(".rodata"); sec != nil {
		if d, err := sec.Data(); err == nil {
			f.bytesText = d
		}
	}
	return f
}

type mitigation struct{ name, state string }

func mitigations(f elfFacts) []mitigation {
	nx := "disabled (executable stack)"
	if flags, ok := f.progTypes[elf.PT_GNU_STACK]; ok && flags&elf.PF_X == 0 {
		nx = "enabled"
	} else if !ok {
		nx = "no GNU_STACK (toolchain default applies)"
	}
	pie := "no (fixed load address)"
	switch {
	case f.etype == elf.ET_DYN && f.hasInterp:
		pie = "yes"
	case f.etype == elf.ET_DYN:
		pie = "shared object"
	}
	relro := "none (GOT writable)"
	if _, ok := f.progTypes[elf.PT_GNU_RELRO]; ok {
		relro = "partial"
		if bindsNow(f) {
			relro = "full"
		}
	}
	canary := "absent"
	if hasAny(f.symbolNames, "__stack_chk_fail", "__stack_chk_guard") {
		canary = "present"
	}
	fortify := "no"
	if n := countSuffix(f.symbolNames, "_chk"); n > 0 {
		fortify = fmt.Sprintf("yes (%d _chk calls)", n)
	}
	out := []mitigation{
		{"NX", nx}, {"PIE", pie}, {"RELRO", relro}, {"Stack canary", canary}, {"FORTIFY", fortify},
		{"Stripped", boolState(!f.hasSymtab, "yes", "no (has .symtab)")},
	}
	if f.machine == elf.EM_X86_64 || f.machine == elf.EM_386 {
		out = append(out,
			mitigation{"CET IBT", boolState(f.cetIBT, "declared (indirect branch tracking)", "not declared")},
			mitigation{"CET SHSTK", boolState(f.cetSHSTK, "declared (shadow stack)", "not declared")},
		)
	}
	if f.runpath != "" {
		out = append(out, mitigation{"RUNPATH/RPATH", f.runpath})
	}
	return out
}

// elfCET reads the GNU property note's x86 feature bits: IBT & shadow stack.
func elfCET(ef *elf.File) (bool, bool) {
	if ef.Machine != elf.EM_X86_64 && ef.Machine != elf.EM_386 {
		return false, false
	}
	sec := ef.Section(".note.gnu.property")
	if sec == nil {
		return false, false
	}
	data, err := sec.Data()
	if err != nil {
		return false, false
	}
	order := ef.ByteOrder
	if order == nil {
		order = binary.LittleEndian
	}
	return parseGNUPropertyNote(data, order, ef.Class == elf.ELFCLASS64)
}

func parseGNUPropertyNote(data []byte, order binary.ByteOrder, is64 bool) (ibt, shstk bool) {
	const (
		gnuPropertyType0 = 5
		x86Feature1And   = 0xc0000002
	)
	align4 := func(n int) int { return (n + 3) &^ 3 }
	for len(data) >= 12 {
		namesz := int(order.Uint32(data[0:4]))
		descsz := int(order.Uint32(data[4:8]))
		typ := order.Uint32(data[8:12])
		if namesz < 0 || descsz < 0 || 12+namesz > len(data) {
			return
		}
		name := strings.TrimRight(string(data[12:12+namesz]), "\x00")
		descStart := align4(12 + namesz)
		if descStart+descsz > len(data) {
			return
		}
		desc := data[descStart : descStart+descsz]
		rest := align4(descStart + descsz)
		if rest > len(data) {
			rest = len(data)
		}
		data = data[rest:]
		if typ != gnuPropertyType0 || name != "GNU" {
			continue
		}
		for len(desc) >= 8 {
			ptype := order.Uint32(desc[0:4])
			datasz := int(order.Uint32(desc[4:8]))
			if datasz < 0 || 8+datasz > len(desc) {
				break
			}
			if ptype == x86Feature1And && datasz >= 4 {
				flags := order.Uint32(desc[8:12])
				if flags&1 != 0 {
					ibt = true
				}
				if flags&2 != 0 {
					shstk = true
				}
			}
			align := 4
			if is64 {
				align = 8
			}
			step := (8 + datasz + align - 1) &^ (align - 1)
			if step <= 0 || step > len(desc) {
				break
			}
			desc = desc[step:]
		}
	}
	return
}

func renderSectionTable(b *strings.Builder, sections []sectionInfo) {
	if len(sections) == 0 {
		return
	}
	b.WriteString("\nsections:\n")
	shown := 0
	for _, s := range sections {
		if s.size == 0 {
			continue
		}
		if shown == 60 {
			fmt.Fprintf(b, "  ... %d more sections\n", len(sections)-shown)
			break
		}
		shown++
		note := ""
		if s.write && s.exe {
			note = " W+X"
		} else if s.entropy > 7.2 && s.size > 1024 {
			note = " high entropy"
		}
		fmt.Fprintf(b, "  %-20s %8d bytes, entropy %.2f%s\n", s.name, s.size, s.entropy, note)
	}
}

func elfSectionEntropy(s *elf.Section) float64 {
	if s == nil || s.Size == 0 {
		return 0
	}
	return streamEntropy(s.Open())
}

func streamEntropy(r io.Reader) float64 {
	d, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return 0
	}
	return byteEntropy(d)
}

func bindsNow(f elfFacts) bool {
	if _, ok := f.dynTags[elf.DT_BIND_NOW]; ok {
		return true
	}
	for _, v := range f.dynTags[elf.DT_FLAGS] {
		if v&uint64(elf.DF_BIND_NOW) != 0 {
			return true
		}
	}
	for _, v := range f.dynTags[elf.DT_FLAGS_1] {
		if v&uint64(elf.DF_1_NOW) != 0 {
			return true
		}
	}
	return false
}

var unsafeImports = map[string]string{
	"gets": "unbounded stack read", "strcpy": "no bounds", "strcat": "no bounds",
	"sprintf": "no bounds", "vsprintf": "no bounds", "scanf": "%s has no bound",
	"sscanf": "%s has no bound", "__isoc99_scanf": "%s has no bound",
	"__isoc99_sscanf": "%s has no bound", "system": "command execution",
	"execve": "command execution", "execlp": "command execution", "popen": "command execution",
	"memcpy": "length often attacker-set", "alloca": "stack size attacker-set",
	"strncpy": "no NUL terminator", "mprotect": "can make memory executable",
	"printf":  "format string if the format is attacker-controlled",
	"fprintf": "format string if the format is attacker-controlled",
	"read":    "length often attacker-set",
}

var intriguingSym = regexp.MustCompile(`(?i)(^|_)(win|flag|shell|backdoor|secret|admin|debug|vuln|getflag|give)`)

func renderELF(b *strings.Builder, ef *elf.File, maxSymbols int) {
	f := extractFacts(ef)
	fmt.Fprintf(b, "format: ELF %s %s %s, entry 0x%x\n", classStr(f.class), machineStr(f.machine), typeStr(f.etype), f.entry)
	if f.interp != "" {
		fmt.Fprintf(b, "interpreter: %s\n", f.interp)
	} else if f.etype == elf.ET_EXEC || f.etype == elf.ET_DYN {
		b.WriteString("interpreter: none (statically linked)\n")
	}
	if len(f.needed) > 0 {
		fmt.Fprintf(b, "dynamic libraries (DT_NEEDED, %d): %s\n", len(f.needed), strings.Join(capList(f.needed, 40), ", "))
	}
	if f.comment != "" {
		fmt.Fprintf(b, "compiler comment: %s\n", f.comment)
	}
	b.WriteString("\nmitigations:\n")
	for _, m := range mitigations(f) {
		fmt.Fprintf(b, "  %-14s %s\n", m.name+":", m.state)
	}

	var unsafe, other []string
	for _, name := range f.imports {
		if why, ok := unsafeImports[name]; ok {
			unsafe = append(unsafe, fmt.Sprintf("%s (%s)", name, why))
		} else {
			other = append(other, name)
		}
	}
	if len(unsafe) > 0 {
		b.WriteString("\nmemory-unsafe imports:\n")
		for _, s := range capList(unsafe, maxSymbols) {
			fmt.Fprintf(b, "  - %s\n", s)
		}
	}
	writeSymGroup(b, "other imports", other, maxSymbols)

	var intriguing []string
	for _, n := range f.symbolNames {
		if intriguingSym.MatchString(n) {
			intriguing = append(intriguing, n)
		}
	}
	writeSymGroup(b, "interesting symbols", intriguing, maxSymbols)

	var wx []string
	renderSectionTable(b, f.sections)
	for _, s := range f.sections {
		if s.write && s.exe {
			wx = append(wx, s.name)
		}
	}
	if len(wx) > 0 {
		fmt.Fprintf(b, "\nW+X sections (writable & executable): %s\n", strings.Join(wx, ", "))
	}

	if sum := surfaceSummary(f, unsafe); len(sum) > 0 {
		b.WriteString("\nattack surface (what the evidence suggests, not an exploit):\n")
		for _, s := range sum {
			fmt.Fprintf(b, "  - %s\n", s)
		}
	}
}

func surfaceSummary(f elfFacts, _ []string) []string {
	var out []string
	m := map[string]string{}
	for _, mi := range mitigations(f) {
		m[mi.name] = mi.state
	}
	hasImport := func(n string) bool { return hasAny(f.imports, n) }
	if hasImport("gets") && m["Stack canary"] == "absent" {
		out = append(out, "gets() with no stack canary: unbounded stack write that no canary would catch (stack buffer overflow class).")
	}
	if strings.HasPrefix(m["NX"], "disabled") {
		out = append(out, "Executable stack: bytes written to the stack can be reached as code.")
	}
	if m["PIE"] == "no (fixed load address)" {
		out = append(out, "No PIE: the binary's own code & GOT sit at fixed, known addresses.")
	}
	if strings.HasPrefix(m["RELRO"], "none") || m["RELRO"] == "partial" {
		out = append(out, "RELRO is "+m["RELRO"]+": the GOT is writable, so a write primitive could redirect a resolved call.")
	}
	if (hasImport("system") || hasImport("execve")) && bytes.Contains(f.bytesText, []byte("/bin/sh")) {
		out = append(out, "Command execution is reachable directly (system/execve present alongside a \"/bin/sh\" string).")
	}
	if hasImport("printf") || hasImport("fprintf") {
		out = append(out, "A printf-family call is imported: a format-string bug is possible if any format argument is attacker-controlled.")
	}
	for _, n := range f.symbolNames {
		if intriguingSym.MatchString(n) {
			out = append(out, fmt.Sprintf("A symbol named %q may be the intended target (check what it does).", n))
			break
		}
	}
	return out
}

var (
	strFlag    = regexp.MustCompile(`(?i)(flag|ctf|key|secret|passw)`)
	strFormat  = regexp.MustCompile(`%[-+ #0-9.*]*[sdxpnu]`)
	strCommand = regexp.MustCompile(`(?i)(/bin/|system|exec|bash|/sh\b)`)
	strPath    = regexp.MustCompile(`(^|[^a-zA-Z])(/[a-zA-Z0-9._/-]{2,}|\./[a-zA-Z0-9._/-]+)`)
)

func renderStrings(b *strings.Builder, data []byte, minLen, maxPer int) {
	all := printableRuns(data, minLen)
	buckets := map[string][]string{}
	order := []string{"flag-like", "format", "commands", "paths"}
	seen := map[string]bool{}
	for _, s := range all {
		if seen[s] {
			continue
		}
		seen[s] = true
		switch {
		case strFlag.MatchString(s):
			buckets["flag-like"] = append(buckets["flag-like"], s)
		case strFormat.MatchString(s):
			buckets["format"] = append(buckets["format"], s)
		case strCommand.MatchString(s):
			buckets["commands"] = append(buckets["commands"], s)
		case strPath.MatchString(s):
			buckets["paths"] = append(buckets["paths"], s)
		}
	}
	fmt.Fprintf(b, "\nstrings: %d printable runs (>= %d chars), %d unique\n", len(all), minLen, len(seen))
	for _, k := range order {
		v := buckets[k]
		if len(v) == 0 {
			continue
		}
		sort.Strings(v)
		fmt.Fprintf(b, "  %s (%d):\n", k, len(v))
		for _, s := range capList(v, maxPer) {
			fmt.Fprintf(b, "    %s\n", oneLine(s, 200))
		}
	}
}

func printableRuns(data []byte, minLen int) []string {
	var out []string
	start := -1
	for i, c := range data {
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			out = append(out, string(data[start:i]))
		}
		start = -1
	}
	if start >= 0 && len(data)-start >= minLen {
		out = append(out, string(data[start:]))
	}
	return out
}

func writeSymGroup(b *strings.Builder, title string, names []string, max int) {
	if len(names) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s (%d):\n", title, len(names))
	for _, s := range capList(names, max) {
		fmt.Fprintf(b, "  - %s\n", s)
	}
}

func capList(s []string, max int) []string {
	if max > 0 && len(s) > max {
		return append(s[:max:max], fmt.Sprintf("...and %d more", len(s)-max))
	}
	return s
}

func hasAny(hay []string, needles ...string) bool {
	set := map[string]bool{}
	for _, h := range hay {
		set[h] = true
	}
	for _, n := range needles {
		if set[n] {
			return true
		}
	}
	return false
}

func countSuffix(names []string, suffix string) int {
	n := 0
	for _, s := range names {
		if strings.HasSuffix(s, suffix) {
			n++
		}
	}
	return n
}

func boolState(v bool, t, fFalse string) string {
	if v {
		return t
	}
	return fFalse
}

func classStr(c elf.Class) string {
	switch c {
	case elf.ELFCLASS32:
		return "32-bit"
	case elf.ELFCLASS64:
		return "64-bit"
	}
	return c.String()
}

func typeStr(t elf.Type) string {
	switch t {
	case elf.ET_EXEC:
		return "executable"
	case elf.ET_DYN:
		return "PIE/shared"
	case elf.ET_REL:
		return "relocatable"
	case elf.ET_CORE:
		return "core dump"
	}
	return t.String()
}

func machineStr(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86-64"
	case elf.EM_386:
		return "x86"
	case elf.EM_AARCH64:
		return "aarch64"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv"
	case elf.EM_MIPS:
		return "mips"
	}
	return m.String()
}

func sniffMagic(d []byte) string {
	for _, m := range []struct {
		sig  []byte
		name string
	}{
		{[]byte("PK\x03\x04"), "ZIP archive"}, {[]byte("%PDF"), "PDF"},
		{[]byte("\x89PNG"), "PNG image"}, {[]byte("\xff\xd8\xff"), "JPEG image"},
		{[]byte("\x1f\x8b"), "gzip"}, {[]byte("7z\xbc\xaf"), "7z archive"},
		{[]byte("MZ"), "PE/DOS executable"}, {[]byte("\xca\xfe\xba\xbe"), "Mach-O (fat)"},
		{[]byte("\xcf\xfa\xed\xfe"), "Mach-O 64"}, {[]byte("\xfe\xed\xfa\xce"), "Mach-O"},
		{[]byte("Rar!"), "RAR archive"}, {[]byte("BZh"), "bzip2"},
		{[]byte("\xfd7zXZ"), "xz"}, {[]byte("OggS"), "Ogg"},
		{[]byte("\x00asm"), "WebAssembly"}, {[]byte("SQLite format"), "SQLite DB"},
	} {
		if bytes.HasPrefix(d, m.sig) {
			return m.name
		}
	}
	return "unknown (not a recognised magic)"
}
