package sift

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strings"
)

// packerSignatures are known packer/protector markers; a hit names the tool
// whose stub or section names are present, not proof of what it protects.
var packerSignatures = []struct {
	marker []byte
	name   string
}{
	{[]byte("UPX!"), "UPX"}, {[]byte("UPX0"), "UPX"}, {[]byte("UPX1"), "UPX"}, {[]byte("UPX2"), "UPX"},
	{[]byte(".aspack"), "ASPack"}, {[]byte(".adata"), "ASPack"}, {[]byte("ByDwing"), "ASPack"},
	{[]byte("PEBundle"), "PEBundle"}, {[]byte(".petite"), "Petite"}, {[]byte(".Themida"), "Themida"},
	{[]byte(".vmp0"), "VMProtect"}, {[]byte(".vmp1"), "VMProtect"},
	{[]byte(".enigma1"), "Enigma Protector"}, {[]byte(".enigma2"), "Enigma Protector"},
	{[]byte(".MPRESS1"), "MPRESS"}, {[]byte(".MPRESS2"), "MPRESS"},
	{[]byte(".mew"), "MEW"}, {[]byte("NSPack"), "NsPack"}, {[]byte("PECompact2"), "PECompact"},
	{[]byte("Y0da"), "Yoda's Protector"},
}

func packerHits(data []byte) []string {
	var hits []string
	seen := map[string]bool{}
	for _, sig := range packerSignatures {
		if !seen[sig.name] && bytes.Contains(data, sig.marker) {
			seen[sig.name] = true
			hits = append(hits, sig.name)
		}
	}
	return hits
}

// renderFileHeuristics reports whole-file entropy and known packer markers.
func renderFileHeuristics(b *strings.Builder, data []byte) {
	if len(data) == 0 {
		return
	}
	entropy := byteEntropy(data)
	hits := packerHits(data)
	fmt.Fprintf(b, "\npacker/entropy: %.2f bits/byte; ", entropy)
	if len(hits) == 0 {
		b.WriteString("no known packer signature matched\n")
	} else {
		fmt.Fprintf(b, "packer signatures: %s\n", strings.Join(hits, ", "))
	}
	if entropy > 7.2 && len(hits) == 0 {
		b.WriteString("  high entropy without a known signature: compressed, encrypted, or a custom packer; static strings & imports may understate behaviour\n")
	}
}

type ropSample struct {
	offset int
	bytes  []byte
}

// scanROPCandidates counts RET-terminated byte windows. It is a raw byte scan,
// not instruction decoding; offsets are the RET byte's file offset.
func scanROPCandidates(data []byte) (count int, samples []ropSample) {
	return scanROPCandidatesIn(data, nil)
}

func renderROPCandidates(b *strings.Builder, data []byte) {
	count, samples := scanROPCandidates(data)
	if count == 0 {
		b.WriteString("ROP candidates (x86/x86-64 raw byte scan): no RET opcode bytes found\n")
		return
	}
	fmt.Fprintf(b, "ROP candidates (x86/x86-64 raw byte scan, not decoded instructions): %d RET-terminated byte windows\n", count)
	for _, s := range samples {
		fmt.Fprintf(b, "  0x%x: % x\n", s.offset, s.bytes)
	}
}

func renderROPCandidatesIn(b *strings.Builder, data []byte, ranges []byteRange, is64 bool) {
	if len(ranges) == 0 {
		renderROPCandidates(b, data)
		return
	}
	arch := "x86"
	if is64 {
		arch = "x86-64"
	}
	gadgets := scanROPGadgets(data, ranges, is64)
	fmt.Fprintf(b, "ROP gadgets (%s byte patterns in executable sections, not full instruction decode): ", arch)
	if len(gadgets) == 0 {
		b.WriteString("no common patterns matched\n")
	} else {
		b.WriteString("\n")
		for _, g := range gadgets {
			offs := make([]string, 0, len(g.offsets))
			for _, off := range g.offsets {
				offs = append(offs, fmt.Sprintf("0x%x", off))
			}
			more := ""
			if g.count > len(g.offsets) {
				more = ", ..."
			}
			fmt.Fprintf(b, "  %-18s %d at %s%s\n", g.name, g.count, strings.Join(offs, ", "), more)
		}
	}
	count, samples := scanROPCandidatesIn(data, ranges)
	if count == 0 {
		fmt.Fprintf(b, "ROP candidates (%s raw RET byte scan in executable sections): no RET opcode bytes found\n", arch)
		return
	}
	fmt.Fprintf(b, "ROP candidates (%s raw RET byte scan in executable sections, not decoded instructions): %d RET-terminated byte windows\n", arch, count)
	for _, s := range samples {
		fmt.Fprintf(b, "  0x%x: % x\n", s.offset, s.bytes)
	}
}

// x86Bits reports 64 or 32 for an x86/x86-64 binary header, else 0.
func x86Bits(data []byte) int {
	if len(data) >= 20 && bytes.HasPrefix(data, []byte("\x7fELF")) {
		var order binary.ByteOrder = binary.LittleEndian
		if data[5] == 2 {
			order = binary.BigEndian
		}
		switch elf.Machine(order.Uint16(data[18:20])) {
		case elf.EM_X86_64:
			return 64
		case elf.EM_386:
			return 32
		}
		return 0
	}
	if len(data) >= 0x40 && bytes.HasPrefix(data, []byte("MZ")) {
		off := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
		if off+6 <= len(data) && bytes.Equal(data[off:off+4], []byte("PE\x00\x00")) {
			switch binary.LittleEndian.Uint16(data[off+4 : off+6]) {
			case 0x8664:
				return 64
			case 0x014c:
				return 32
			}
		}
		return 0
	}
	if len(data) >= 8 {
		var order binary.ByteOrder
		var is64 bool
		switch {
		case bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}):
			order, is64 = binary.LittleEndian, true
		case bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}):
			order = binary.LittleEndian
		case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xcf}):
			order, is64 = binary.BigEndian, true
		case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xce}):
			order = binary.BigEndian
		default:
			return 0
		}
		cpu := order.Uint32(data[4:8])
		if cpu != 0x01000007 && cpu != 0x00000007 {
			return 0
		}
		if is64 || cpu == 0x01000007 {
			return 64
		}
		return 32
	}
	return 0
}

// isX86Binary reports whether the header names an x86 or x86-64 target.
func isX86Binary(data []byte) bool {
	return x86Bits(data) != 0
}
