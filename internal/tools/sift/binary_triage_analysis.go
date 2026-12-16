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
	const maxWindow = 6
	seen := map[string]bool{}
	for i, c := range data {
		if c != 0xc3 && c != 0xc2 && c != 0xcb && c != 0xca {
			continue
		}
		count++
		if len(samples) >= 8 {
			continue
		}
		start := max(0, i-maxWindow+1)
		window := data[start : i+1]
		key := string(window)
		if seen[key] {
			continue
		}
		seen[key] = true
		samples = append(samples, ropSample{offset: i, bytes: append([]byte(nil), window...)})
	}
	return count, samples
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

// isX86Binary reports whether the header names an x86 or x86-64 target.
func isX86Binary(data []byte) bool {
	if len(data) >= 20 && bytes.HasPrefix(data, []byte("\x7fELF")) {
		var order binary.ByteOrder = binary.LittleEndian
		if data[5] == 2 {
			order = binary.BigEndian
		}
		m := elf.Machine(order.Uint16(data[18:20]))
		return m == elf.EM_X86_64 || m == elf.EM_386
	}
	if len(data) >= 0x40 && bytes.HasPrefix(data, []byte("MZ")) {
		off := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
		if off+6 <= len(data) && bytes.Equal(data[off:off+4], []byte("PE\x00\x00")) {
			m := binary.LittleEndian.Uint16(data[off+4 : off+6])
			return m == 0x8664 || m == 0x014c
		}
	}
	if len(data) >= 8 && bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}) {
		cpu := binary.LittleEndian.Uint32(data[4:8])
		return cpu == 0x01000007 || cpu == 0x00000007
	}
	return false
}
