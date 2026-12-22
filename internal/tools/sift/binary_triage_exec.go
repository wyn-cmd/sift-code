package sift

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"sort"
)

type byteRange struct {
	start, end int
}

const (
	machoSecPureInstructions = 0x80000000
	machoSecSomeInstructions = 0x00000400
	machoProtExecute         = 4
)

// executableRanges returns the file-offset spans a loader may execute for ELF,
// PE & Mach-O binaries; an unparsable or non-binary file yields none.
func executableRanges(data []byte) []byteRange {
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		return elfExecRanges(data)
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return peExecRanges(data)
	}
	return machoExecRanges(data)
}

func elfExecRanges(data []byte) []byteRange {
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer ef.Close()
	var out []byteRange
	for _, s := range ef.Sections {
		if s.Flags&elf.SHF_EXECINSTR != 0 && s.Size > 0 {
			out = addByteRange(out, s.Offset, s.Offset+s.Size, len(data))
		}
	}
	if len(out) == 0 {
		for _, p := range ef.Progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz > 0 {
				out = addByteRange(out, p.Off, p.Off+p.Filesz, len(data))
			}
		}
	}
	return mergeByteRanges(out)
}

func peExecRanges(data []byte) []byteRange {
	pf, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer pf.Close()
	var out []byteRange
	for _, s := range pf.Sections {
		if s.Characteristics&0x20000000 == 0 || s.Size == 0 {
			continue
		}
		start := uint64(s.Offset)
		out = addByteRange(out, start, start+uint64(s.Size), len(data))
	}
	return mergeByteRanges(out)
}

func machoExecRanges(data []byte) []byteRange {
	if ff, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		defer ff.Close()
		var out []byteRange
		for _, arch := range ff.Arches {
			out = appendMachORanges(out, arch.File, uint64(arch.Offset), len(data))
		}
		return mergeByteRanges(out)
	}
	mf, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer mf.Close()
	return mergeByteRanges(appendMachORanges(nil, mf, 0, len(data)))
}

func appendMachORanges(out []byteRange, mf *macho.File, base uint64, n int) []byteRange {
	before := len(out)
	for _, s := range mf.Sections {
		if s.Size == 0 {
			continue
		}
		exec := s.Flags&(machoSecPureInstructions|machoSecSomeInstructions) != 0 || s.Name == "__text"
		if exec {
			start := base + uint64(s.Offset)
			out = addByteRange(out, start, start+s.Size, n)
		}
	}
	if len(out) > before {
		return out
	}
	for _, l := range mf.Loads {
		seg, ok := l.(*macho.Segment)
		if !ok || seg.Prot&machoProtExecute == 0 || seg.Filesz == 0 {
			continue
		}
		start := base + seg.Offset
		out = addByteRange(out, start, start+seg.Filesz, n)
	}
	return out
}

func addByteRange(out []byteRange, start, end uint64, n int) []byteRange {
	if n <= 0 || end <= start || start >= uint64(n) {
		return out
	}
	if end > uint64(n) {
		end = uint64(n)
	}
	return append(out, byteRange{int(start), int(end)})
}

func mergeByteRanges(in []byteRange) []byteRange {
	if len(in) < 2 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i].start < in[j].start })
	out := in[:1]
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end {
			last.end = max(last.end, r.end)
			continue
		}
		out = append(out, r)
	}
	return out
}

func scanByteRanges(data []byte, ranges []byteRange, fn func(seg []byte, base int)) {
	if len(ranges) == 0 {
		fn(data, 0)
		return
	}
	for _, r := range ranges {
		if r.start < 0 || r.end > len(data) || r.start >= r.end {
			continue
		}
		fn(data[r.start:r.end], r.start)
	}
}

type ropPattern struct {
	name  string
	bytes []byte
}

var ropPatterns64 = []ropPattern{
	{"pop rdi; ret", []byte{0x5f, 0xc3}},
	{"pop rsi; ret", []byte{0x5e, 0xc3}},
	{"pop rdx; ret", []byte{0x5a, 0xc3}},
	{"pop rax; ret", []byte{0x58, 0xc3}},
	{"pop rcx; ret", []byte{0x59, 0xc3}},
	{"pop rbx; ret", []byte{0x5b, 0xc3}},
	{"pop rbp; ret", []byte{0x5d, 0xc3}},
	{"pop rsp; ret", []byte{0x5c, 0xc3}},
	{"pop r8; ret", []byte{0x41, 0x58, 0xc3}},
	{"pop r9; ret", []byte{0x41, 0x59, 0xc3}},
	{"pop r10; ret", []byte{0x41, 0x5a, 0xc3}},
	{"pop r11; ret", []byte{0x41, 0x5b, 0xc3}},
	{"pop r12; ret", []byte{0x41, 0x5c, 0xc3}},
	{"pop r13; ret", []byte{0x41, 0x5d, 0xc3}},
	{"pop r14; ret", []byte{0x41, 0x5e, 0xc3}},
	{"pop r15; ret", []byte{0x41, 0x5f, 0xc3}},
	{"leave; ret", []byte{0xc9, 0xc3}},
	{"syscall; ret", []byte{0x0f, 0x05, 0xc3}},
	{"jmp rsp", []byte{0xff, 0xe4}},
}

var ropPatterns32 = []ropPattern{
	{"pop edi; ret", []byte{0x5f, 0xc3}},
	{"pop esi; ret", []byte{0x5e, 0xc3}},
	{"pop edx; ret", []byte{0x5a, 0xc3}},
	{"pop eax; ret", []byte{0x58, 0xc3}},
	{"pop ecx; ret", []byte{0x59, 0xc3}},
	{"pop ebx; ret", []byte{0x5b, 0xc3}},
	{"pop ebp; ret", []byte{0x5d, 0xc3}},
	{"pop esp; ret", []byte{0x5c, 0xc3}},
	{"leave; ret", []byte{0xc9, 0xc3}},
	{"int 0x80; ret", []byte{0xcd, 0x80, 0xc3}},
	{"jmp esp", []byte{0xff, 0xe4}},
}

type ropGadget struct {
	name    string
	count   int
	offsets []int
}

// scanROPGadgets matches common RET-terminated gadget byte patterns inside the
// executable ranges; it is pattern matching, not a general instruction decoder.
func scanROPGadgets(data []byte, ranges []byteRange, is64 bool) []ropGadget {
	patterns := ropPatterns32
	if is64 {
		patterns = ropPatterns64
	}
	byFirst := map[byte][]int{}
	for i, p := range patterns {
		byFirst[p.bytes[0]] = append(byFirst[p.bytes[0]], i)
	}
	type stat struct {
		count   int
		offsets []int
	}
	stats := make([]stat, len(patterns))
	scanByteRanges(data, ranges, func(seg []byte, base int) {
		for i := 0; i < len(seg); i++ {
			for _, pi := range byFirst[seg[i]] {
				p := patterns[pi]
				if i+len(p.bytes) <= len(seg) && bytes.Equal(seg[i:i+len(p.bytes)], p.bytes) {
					stats[pi].count++
					if len(stats[pi].offsets) < 4 {
						stats[pi].offsets = append(stats[pi].offsets, base+i)
					}
				}
			}
		}
	})
	out := make([]ropGadget, 0, len(patterns))
	for i, p := range patterns {
		if stats[i].count == 0 {
			continue
		}
		out = append(out, ropGadget{name: p.name, count: stats[i].count, offsets: stats[i].offsets})
	}
	return out
}

// scanROPCandidatesIn counts RET opcode bytes inside ranges (whole file when
// ranges is empty). Offsets are absolute file offsets.
func scanROPCandidatesIn(data []byte, ranges []byteRange) (count int, samples []ropSample) {
	seen := map[string]bool{}
	scanByteRanges(data, ranges, func(seg []byte, base int) {
		for i, c := range seg {
			if c != 0xc3 && c != 0xc2 && c != 0xcb && c != 0xca {
				continue
			}
			count++
			if len(samples) >= 8 {
				continue
			}
			start := max(0, i-5)
			window := append([]byte(nil), seg[start:i+1]...)
			key := string(window)
			if seen[key] {
				continue
			}
			seen[key] = true
			samples = append(samples, ropSample{offset: base + i, bytes: window})
		}
	})
	return count, samples
}
