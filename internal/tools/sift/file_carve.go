package sift

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// fileCarveTool maps what a file contains without extracting or writing
// anything: embedded file signatures at any offset, where the primary
// container logically ends, & the bytes appended after it.
type fileCarveTool struct{ root string }

func newFileCarveTool(root string) *fileCarveTool { return &fileCarveTool{root: root} }

func (t *fileCarveTool) Name() string   { return "file_carve" }
func (t *fileCarveTool) ReadOnly() bool { return true }
func (t *fileCarveTool) Description() string {
	return "Offline forensic structure map of a workspace file, read-only. op=map (default) scans every offset for embedded file signatures (ZIP, PNG, JPEG, GIF, PDF, gzip, bzip2, xz, 7z, RAR, ELF, SQLite, KeePass, tar, RIFF, Ogg), finds where the primary container logically ends (PNG IEND, JPEG EOI, PDF %%EOF, ZIP end record), & reports appended trailing data with a preview: the classic stego & polyglot checks. op=hexdump shows offset & length as hex & ASCII. It writes nothing; carve with dd or binwalk through the shell."
}

func (t *fileCarveTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative file to map." },
    "op": { "type": "string", "enum": ["map","hexdump"], "description": "map (default) or hexdump." },
    "offset": { "type": "integer", "description": "hexdump start offset in bytes (default 0)." },
    "length": { "type": "integer", "description": "hexdump length (default 256, max 4096)." },
    "max_items": { "type": "integer", "description": "Embedded signatures to list (default 60, max 500)." }
  }
}`)
}

const carveMaxBytes = 256 << 20

func (t *fileCarveTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Path     string `json:"path"`
		Op       string `json:"op"`
		Offset   int    `json:"offset"`
		Length   int    `json:"length"`
		MaxItems int    `json:"max_items"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("file_carve: invalid args: %w", err)
	}
	rel, err := scannerHost{root: t.root}.confine(args.Path, "")
	if err != nil {
		return "", fmt.Errorf("file_carve: %w", err)
	}
	data, err := readFileLimited(t.root, rel, carveMaxBytes)
	if err != nil {
		return "", fmt.Errorf("file_carve: %w", err)
	}
	capped := len(data) > carveMaxBytes
	if capped {
		data = data[:carveMaxBytes]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "file_carve: %s (%d bytes)\n", rel, len(data))
	if capped {
		fmt.Fprintf(&b, "note: only the first %d bytes were read\n", carveMaxBytes)
	}
	switch args.Op {
	case "", "map":
		carveMap(&b, data, clampCount(args.MaxItems, 60, 500), rel)
	case "hexdump":
		if args.Offset < 0 || args.Offset >= len(data) {
			return "", fmt.Errorf("file_carve: offset %d is outside the file (size %d)", args.Offset, len(data))
		}
		end := min(args.Offset+clampCount(args.Length, 256, 4096), len(data))
		b.WriteString(hexDump(data[args.Offset:end], args.Offset))
	default:
		return "", fmt.Errorf("file_carve: unknown op %q", args.Op)
	}
	return capRender(b.String()), nil
}

type carveSig struct {
	magic []byte
	name  string
	at    int // magic sits this many bytes after the file's start (tar)
	valid func(d []byte, off int) bool
}

var carveSigs = []carveSig{
	{magic: []byte("\x89PNG\r\n\x1a\n"), name: "PNG image"},
	{magic: []byte("\xff\xd8\xff"), name: "JPEG image"},
	{magic: []byte("GIF87a"), name: "GIF image"},
	{magic: []byte("GIF89a"), name: "GIF image"},
	{magic: []byte("%PDF-"), name: "PDF document"},
	{magic: []byte("PK\x03\x04"), name: "ZIP entry (also docx/xlsx/jar/apk)"},
	{magic: []byte("PK\x05\x06"), name: "ZIP end-of-central-directory"},
	{magic: []byte("\x1f\x8b\x08"), name: "gzip stream"},
	{magic: []byte("BZh"), name: "bzip2 stream", valid: func(d []byte, o int) bool {
		return o+10 <= len(d) && d[o+3] >= '1' && d[o+3] <= '9' && bytes.Equal(d[o+4:o+10], []byte("1AY&SY"))
	}},
	{magic: []byte("\xfd7zXZ\x00"), name: "xz stream"},
	{magic: []byte("7z\xbc\xaf\x27\x1c"), name: "7z archive"},
	{magic: []byte("Rar!\x1a\x07"), name: "RAR archive"},
	{magic: []byte("\x7fELF"), name: "ELF binary"},
	{magic: []byte("SQLite format 3\x00"), name: "SQLite database"},
	{magic: []byte("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"), name: "KeePass kdbx database"},
	{magic: []byte("ustar"), name: "tar archive", at: 257},
	{magic: []byte("RIFF"), name: "RIFF container (WAV/AVI/WEBP)", valid: func(d []byte, o int) bool { return o+12 <= len(d) }},
	{magic: []byte("OggS"), name: "Ogg stream"},
	{magic: []byte("MZ"), name: "PE/DOS executable", valid: func(d []byte, o int) bool {
		return o+0x40 <= len(d) && peHeaderAt(d, o)
	}},
}

func peHeaderAt(d []byte, o int) bool {
	lfanew := int(binary.LittleEndian.Uint32(d[o+0x3c : o+0x40]))
	p := o + lfanew
	return lfanew > 0 && p+4 <= len(d) && bytes.Equal(d[p:p+4], []byte("PE\x00\x00"))
}

type carveHit struct {
	off  int
	name string
}

func scanSignatures(data []byte, limit int) ([]carveHit, int) {
	var hits []carveHit
	total := 0
	for _, s := range carveSigs {
		from := 0
		for from < len(data) {
			i := bytes.Index(data[from:], s.magic)
			if i < 0 {
				break
			}
			pos := from + i
			from = pos + 1
			start := pos - s.at
			if start < 0 || (s.valid != nil && !s.valid(data, start)) {
				continue
			}
			total++
			if len(hits) < limit*4 {
				hits = append(hits, carveHit{start, s.name})
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].off < hits[j].off })
	return hits, total
}

// containerEnd reports where the file's primary container logically ends,
// or -1 when its format is not one whose end can be located.
func containerEnd(data []byte) (string, int) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		if i := bytes.Index(data, []byte("IEND")); i >= 0 && i+8 <= len(data) {
			return "PNG (IEND chunk + CRC)", i + 8
		}
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		end := -1
		limit := len(data)
		for _, h := range firstForeign(data, "JPEG image") {
			limit = h
			break
		}
		if i := bytes.LastIndex(data[:limit], []byte("\xff\xd9")); i >= 0 {
			end = i + 2
		}
		return "JPEG (end-of-image marker FFD9)", end
	case bytes.HasPrefix(data, []byte("%PDF-")):
		if i := bytes.LastIndex(data, []byte("%%EOF")); i >= 0 {
			end := i + 5
			for end < len(data) && (data[end] == '\r' || data[end] == '\n') {
				end++
			}
			return "PDF (last %%EOF)", end
		}
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		if i := bytes.LastIndex(data, []byte("PK\x05\x06")); i >= 0 && i+22 <= len(data) {
			comment := int(binary.LittleEndian.Uint16(data[i+20 : i+22]))
			return "ZIP (end-of-central-directory + comment)", min(i+22+comment, len(data))
		}
	}
	return "", -1
}

// firstForeign lists offsets after 0 of signatures that are not the primary type.
func firstForeign(data []byte, primary string) []int {
	hits, _ := scanSignatures(data, 50)
	var out []int
	for _, h := range hits {
		if h.off > 0 && h.name != primary {
			out = append(out, h.off)
		}
	}
	return out
}

func carveMap(b *strings.Builder, data []byte, limit int, rel string) {
	fmt.Fprintf(b, "primary: %s, entropy %.2f bits/byte\n", sniffMagic(data), byteEntropy(data))
	hits, total := scanSignatures(data, limit)
	fmt.Fprintf(b, "\nembedded signatures (%d found):\n", total)
	if total == 0 {
		b.WriteString("  none\n")
	}
	for i, h := range hits {
		if i >= limit {
			fmt.Fprintf(b, "  ...and %d more\n", total-limit)
			break
		}
		tag := ""
		if h.off > 0 {
			tag = "  <-- embedded"
		}
		fmt.Fprintf(b, "  0x%08x (%d)  %s%s\n", h.off, h.off, h.name, tag)
	}
	kind, end := containerEnd(data)
	if end < 0 {
		b.WriteString("\ncontainer end: not determined for this format\n")
		return
	}
	fmt.Fprintf(b, "\ncontainer end: %s at offset %d (0x%x)\n", kind, end, end)
	trailing := len(data) - end
	if trailing <= 0 {
		b.WriteString("appended data: none\n")
		return
	}
	tail := data[end:]
	fmt.Fprintf(b, "appended data: %d bytes after the container end  <-- check this\n", trailing)
	fmt.Fprintf(b, "  starts as: %s\n", sniffMagic(tail))
	if runs := printableRuns(tail, 6); len(runs) > 0 {
		b.WriteString("  strings:\n")
		for i, s := range runs {
			if i >= 10 {
				break
			}
			fmt.Fprintf(b, "    %s\n", oneLine(s, 160))
		}
	}
	b.WriteString(hexDump(tail[:min(64, len(tail))], end))
	fmt.Fprintf(b, "  carve it with: dd if=%s of=appended.bin bs=1 skip=%d\n", rel, end)
}

func hexDump(d []byte, base int) string {
	var b strings.Builder
	for i := 0; i < len(d); i += 16 {
		row := d[i:min(i+16, len(d))]
		fmt.Fprintf(&b, "  %08x  ", base+i)
		for j := range 16 {
			if j < len(row) {
				fmt.Fprintf(&b, "%02x ", row[j])
			} else {
				b.WriteString("   ")
			}
			if j == 7 {
				b.WriteByte(' ')
			}
		}
		b.WriteString(" |")
		for _, c := range row {
			if c >= 0x20 && c < 0x7f {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}
