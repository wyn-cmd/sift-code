package sift

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	mediaMetaMaxBytes     = 64 << 20
	mediaMetaMaxZlibBytes = 1 << 20
	mediaMetaMaxFields    = 120
)

var (
	pdfInfoKeyRe = regexp.MustCompile(`/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)`)
	xmpTagRe     = regexp.MustCompile(`(?is)<((?:dc|xmp|exif|pdf|photoshop|tiff):[a-zA-Z0-9_]+)(?:\s[^>]*)?>([^<]{1,240})</`)
)

type mediaMetadataTool struct {
	root string
}

func newMediaMetadataTool(root string) *mediaMetadataTool {
	return &mediaMetadataTool{root: root}
}

func (*mediaMetadataTool) Name() string   { return "media_metadata" }
func (*mediaMetadataTool) ReadOnly() bool { return true }
func (*mediaMetadataTool) Description() string {
	return "Extract offline provenance and metadata from images and documents inside the workspace without external tools. Supports JPEG (EXIF, camera/lens, timestamps, GPS converted to decimal degrees, XMP), PNG (eXIf, tEXt/iTXt/zTXt, tIME), PDF (/Info dictionary, XMP tags, incremental update count), and OOXML (.docx/.xlsx/.pptx core/app properties and comment/revision presence). All extracted strings are sanitized and length-capped; never contacts the network."
}

func (*mediaMetadataTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative path to a JPEG, PNG, PDF, or OOXML (.docx/.xlsx/.pptx) file." }
  }
}`)
}

func (t *mediaMetadataTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("media_metadata: invalid args: %w", err)
	}
	rel, err := scannerHost{root: t.root}.confine(a.Path, "")
	if err != nil || strings.TrimSpace(a.Path) == "" {
		return "", fmt.Errorf("media_metadata: path: %w", orMissing(err))
	}
	full := filepath.Join(t.root, rel)
	fi, err := os.Stat(full)
	if err != nil {
		return "", fmt.Errorf("media_metadata: %w", err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("media_metadata: %s is a directory", rel)
	}
	if fi.Size() > mediaMetaMaxBytes {
		return "", fmt.Errorf("media_metadata: %s exceeds %d bytes", rel, mediaMetaMaxBytes)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", fmt.Errorf("media_metadata: %w", err)
	}
	kind, fields, notes := extractMediaMetadata(rel, data)
	var b strings.Builder
	fmt.Fprintf(&b, "media_metadata %s (format: %s, size: %d bytes):\n", rel, kind, len(data))
	if len(fields) == 0 {
		b.WriteString("  no metadata fields found\n")
	} else {
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > mediaMetaMaxFields {
			keys = keys[:mediaMetaMaxFields]
		}
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %s\n", k, oneLine(fields[k], 240))
		}
	}
	for _, n := range notes {
		fmt.Fprintf(&b, "  note: %s\n", n)
	}
	return capRender(b.String()), nil
}

func extractMediaMetadata(name string, data []byte) (string, map[string]string, []string) {
	fields := make(map[string]string)
	var notes []string
	ext := strings.ToLower(filepath.Ext(name))
	switch {
	case len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF:
		parseJPEGMetadata(data, fields, &notes)
		return "jpeg", fields, notes
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		parsePNGMetadata(data, fields, &notes)
		return "png", fields, notes
	case len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")):
		parsePDFMetadata(data, fields, &notes)
		return "pdf", fields, notes
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) &&
		(ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".zip"):
		if parseOOXMLMetadata(data, fields, &notes) {
			return "ooxml", fields, notes
		}
		return "zip", fields, notes
	default:
		notes = append(notes, "unsupported or unrecognized container format")
		return "unknown", fields, notes
	}
}

func parseJPEGMetadata(data []byte, fields map[string]string, notes *[]string) {
	pos := 2
	for pos+4 <= len(data) {
		if data[pos] != 0xFF {
			break
		}
		marker := data[pos+1]
		pos += 2
		if marker == 0xD9 || marker == 0xDA {
			break
		}
		if marker == 0x00 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8) {
			continue
		}
		if pos+2 > len(data) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			break
		}
		payload := data[pos+2 : pos+segLen]
		if marker == 0xE1 {
			switch {
			case bytes.HasPrefix(payload, []byte("Exif\x00\x00")):
				parseTIFFExif(payload[6:], fields, notes)
			case bytes.HasPrefix(payload, []byte("http://ns.adobe.com/xap/1.0/\x00")):
				parseXMPTags(payload[29:], fields)
			}
		} else if marker == 0xFE {
			if txt := strings.TrimSpace(string(payload)); txt != "" {
				fields["jpeg.comment"] = txt
			}
		}
		pos += segLen
	}
}

func parsePNGMetadata(data []byte, fields map[string]string, notes *[]string) {
	pos := 8
	for pos+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		ctype := string(data[pos+4 : pos+8])
		pos += 8
		if length < 0 || pos+length+4 > len(data) {
			break
		}
		payload := data[pos : pos+length]
		pos += length + 4 // skip CRC
		switch ctype {
		case "eXIf":
			parseTIFFExif(payload, fields, notes)
		case "tIME":
			if len(payload) == 7 {
				y := binary.BigEndian.Uint16(payload[0:2])
				fields["png.time"] = fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, payload[2], payload[3], payload[4], payload[5], payload[6])
			}
		case "tEXt":
			if k, v, ok := bytes.Cut(payload, []byte{0}); ok && len(k) > 0 {
				fields["png."+oneLine(string(k), 40)] = string(v)
			}
		case "zTXt":
			if k, rest, ok := bytes.Cut(payload, []byte{0}); ok && len(rest) >= 2 && rest[0] == 0 {
				if r, err := zlib.NewReader(bytes.NewReader(rest[1:])); err == nil {
					if out, err := io.ReadAll(io.LimitReader(r, mediaMetaMaxZlibBytes)); err == nil {
						fields["png."+oneLine(string(k), 40)] = string(out)
					}
					_ = r.Close()
				}
			}
		case "iTXt":
			parts := bytes.SplitN(payload, []byte{0}, 5)
			if len(parts) == 5 && len(parts[0]) > 0 {
				key := oneLine(string(parts[0]), 40)
				val := parts[4]
				if len(parts[1]) >= 1 && parts[1][0] == 1 && len(val) > 0 {
					if r, err := zlib.NewReader(bytes.NewReader(val)); err == nil {
						if out, err := io.ReadAll(io.LimitReader(r, mediaMetaMaxZlibBytes)); err == nil {
							val = out
						}
						_ = r.Close()
					}
				}
				if strings.EqualFold(key, "XML:com.adobe.xmp") {
					parseXMPTags(val, fields)
				} else {
					fields["png."+key] = string(val)
				}
			}
		case "IEND":
			return
		}
	}
}

func parseTIFFExif(tiff []byte, fields map[string]string, notes *[]string) {
	if len(tiff) < 8 {
		return
	}
	var bo binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return
	}
	if bo.Uint16(tiff[2:4]) != 42 {
		return
	}
	ifd0Off := int(bo.Uint32(tiff[4:8]))
	exifOff, gpsOff := 0, 0
	readTIFFIFD(tiff, bo, ifd0Off, "exif", fields, &exifOff, &gpsOff)
	if exifOff > 0 {
		readTIFFIFD(tiff, bo, exifOff, "exif", fields, nil, nil)
	}
	if gpsOff > 0 {
		gps := make(map[string]string)
		gpsNums := make(map[uint16][]float64)
		readTIFFGPS(tiff, bo, gpsOff, gps, gpsNums)
		for k, v := range gps {
			fields["gps."+k] = v
		}
		if lat, ok := dmsToDecimal(gpsNums[0x0002], gps["lat_ref"]); ok {
			if lon, ok2 := dmsToDecimal(gpsNums[0x0004], gps["lon_ref"]); ok2 {
				fields["gps.decimal"] = fmt.Sprintf("%.6f, %.6f", lat, lon)
				*notes = append(*notes, "EXIF GPS coordinates present (converted to decimal degrees)")
			}
		}
	}
}

var exifTagNames = map[uint16]string{
	0x010F: "make",
	0x0110: "model",
	0x0112: "orientation",
	0x0131: "software",
	0x0132: "datetime",
	0x013B: "artist",
	0x8298: "copyright",
	0x9003: "datetime_original",
	0x9004: "create_date",
	0x9010: "offset_time",
	0x9011: "offset_time_original",
	0x920A: "focal_length_mm",
	0xA405: "focal_length_35mm",
	0xA431: "body_serial",
	0xA434: "lens_model",
}

func readTIFFIFD(tiff []byte, bo binary.ByteOrder, off int, prefix string, fields map[string]string, exifPtr, gpsPtr *int) {
	if off < 0 || off+2 > len(tiff) {
		return
	}
	count := int(bo.Uint16(tiff[off : off+2]))
	if count > 256 || off+2+count*12 > len(tiff) {
		return
	}
	for i := 0; i < count; i++ {
		e := tiff[off+2+i*12 : off+2+(i+1)*12]
		tag := bo.Uint16(e[0:2])
		typ := bo.Uint16(e[2:4])
		cnt := bo.Uint32(e[4:8])
		if exifPtr != nil && tag == 0x8769 {
			*exifPtr = int(bo.Uint32(e[8:12]))
			continue
		}
		if gpsPtr != nil && tag == 0x8825 {
			*gpsPtr = int(bo.Uint32(e[8:12]))
			continue
		}
		name, ok := exifTagNames[tag]
		if !ok {
			continue
		}
		if val := readTIFFValue(tiff, bo, typ, cnt, e[8:12]); val != "" {
			fields[prefix+"."+name] = val
		}
	}
}

func readTIFFGPS(tiff []byte, bo binary.ByteOrder, off int, gps map[string]string, nums map[uint16][]float64) {
	if off < 0 || off+2 > len(tiff) {
		return
	}
	count := int(bo.Uint16(tiff[off : off+2]))
	if count > 64 || off+2+count*12 > len(tiff) {
		return
	}
	for i := 0; i < count; i++ {
		e := tiff[off+2+i*12 : off+2+(i+1)*12]
		tag := bo.Uint16(e[0:2])
		typ := bo.Uint16(e[2:4])
		cnt := bo.Uint32(e[4:8])
		switch tag {
		case 0x0001:
			gps["lat_ref"] = strings.TrimSpace(readTIFFValue(tiff, bo, typ, cnt, e[8:12]))
		case 0x0003:
			gps["lon_ref"] = strings.TrimSpace(readTIFFValue(tiff, bo, typ, cnt, e[8:12]))
		case 0x0002, 0x0004:
			if typ == 5 && cnt == 3 {
				valOff := int(bo.Uint32(e[8:12]))
				if valOff >= 0 && valOff+24 <= len(tiff) {
					vals := make([]float64, 3)
					for j := 0; j < 3; j++ {
						num := bo.Uint32(tiff[valOff+j*8 : valOff+j*8+4])
						den := bo.Uint32(tiff[valOff+j*8+4 : valOff+j*8+8])
						if den == 0 {
							vals = nil
							break
						}
						vals[j] = float64(num) / float64(den)
					}
					if len(vals) == 3 {
						nums[tag] = vals
					}
				}
			}
		case 0x0006:
			if val := readTIFFValue(tiff, bo, typ, cnt, e[8:12]); val != "" {
				gps["altitude_m"] = val
			}
		case 0x001D:
			if val := readTIFFValue(tiff, bo, typ, cnt, e[8:12]); val != "" {
				gps["datestamp"] = val
			}
		}
	}
}

func readTIFFValue(tiff []byte, bo binary.ByteOrder, typ uint16, cnt uint32, raw4 []byte) string {
	switch typ {
	case 2: // ASCII
		if cnt == 0 || cnt > 4096 {
			return ""
		}
		var b []byte
		if cnt <= 4 {
			b = raw4[:cnt]
		} else {
			off := int(bo.Uint32(raw4))
			if off < 0 || off+int(cnt) > len(tiff) {
				return ""
			}
			b = tiff[off : off+int(cnt)]
		}
		return strings.TrimRight(string(b), "\x00 ")
	case 3: // SHORT
		if cnt >= 1 {
			return fmt.Sprintf("%d", bo.Uint16(raw4[:2]))
		}
	case 5: // RATIONAL
		if cnt == 1 {
			off := int(bo.Uint32(raw4))
			if off >= 0 && off+8 <= len(tiff) {
				num := bo.Uint32(tiff[off : off+4])
				den := bo.Uint32(tiff[off+4 : off+8])
				if den != 0 {
					return fmt.Sprintf("%.2f", float64(num)/float64(den))
				}
			}
		}
	}
	return ""
}

func dmsToDecimal(dms []float64, ref string) (float64, bool) {
	if len(dms) != 3 {
		return 0, false
	}
	dec := dms[0] + dms[1]/60.0 + dms[2]/3600.0
	if math.IsNaN(dec) || math.IsInf(dec, 0) || dec > 180 {
		return 0, false
	}
	r := strings.ToUpper(strings.TrimSpace(ref))
	if r == "S" || r == "W" {
		dec = -dec
	}
	return dec, true
}

func parseXMPTags(xmp []byte, fields map[string]string) {
	for _, m := range xmpTagRe.FindAllSubmatch(xmp, 40) {
		key := "xmp." + strings.ToLower(string(m[1]))
		val := strings.TrimSpace(string(m[2]))
		if val != "" {
			if _, exists := fields[key]; !exists {
				fields[key] = val
			}
		}
	}
}

func parsePDFMetadata(data []byte, fields map[string]string, notes *[]string) {
	if m := bytes.IndexByte(data, '\n'); m > 5 && m < 32 {
		fields["pdf.header"] = strings.TrimSpace(string(data[:m]))
	}
	eofCount := bytes.Count(data, []byte("%%EOF"))
	if eofCount > 1 {
		*notes = append(*notes, fmt.Sprintf("PDF has %d %%EOF markers (incremental updates present)", eofCount))
	}
	for _, m := range pdfInfoKeyRe.FindAllSubmatch(data, 40) {
		k := "pdf." + strings.ToLower(string(m[1]))
		v := unescapePDFString(string(m[2]))
		if strings.TrimSpace(v) != "" {
			if _, exists := fields[k]; !exists {
				fields[k] = v
			}
		}
	}
	if start := bytes.Index(data, []byte("<x:xmpmeta")); start >= 0 {
		end := bytes.Index(data[start:], []byte("</x:xmpmeta>"))
		if end > 0 && end < 128<<10 {
			parseXMPTags(data[start:start+end], fields)
		}
	}
}

func unescapePDFString(s string) string {
	r := strings.NewReplacer(`\n`, " ", `\r`, " ", `\t`, " ", `\(`, "(", `\)`, ")", `\\`, `\`)
	return strings.TrimSpace(r.Replace(s))
}

func parseOOXMLMetadata(data []byte, fields map[string]string, notes *[]string) bool {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	isOOXML := false
	hasComments := false
	for _, f := range zr.File {
		switch f.Name {
		case "docProps/core.xml", "docProps/app.xml":
			isOOXML = true
			parseXMLProps(f, strings.TrimSuffix(filepath.Base(f.Name), ".xml"), fields)
		case "word/comments.xml", "ppt/commentAuthors.xml":
			hasComments = true
		default:
			if strings.HasPrefix(f.Name, "xl/comments") && strings.HasSuffix(f.Name, ".xml") {
				hasComments = true
			}
		}
	}
	if hasComments {
		*notes = append(*notes, "document contains embedded comments/comment authors")
	}
	return isOOXML
}

func parseXMLProps(f *zip.File, prefix string, fields map[string]string) {
	rc, err := f.Open()
	if err != nil {
		return
	}
	defer rc.Close()
	dec := xml.NewDecoder(io.LimitReader(rc, 256<<10))
	cur := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = strings.ToLower(t.Name.Local)
		case xml.EndElement:
			cur = ""
		case xml.CharData:
			if cur != "" {
				if val := strings.TrimSpace(string(t)); val != "" {
					fields["ooxml."+prefix+"."+cur] = val
				}
			}
		}
	}
}
