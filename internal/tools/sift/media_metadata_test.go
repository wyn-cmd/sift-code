package sift

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func TestExtractMediaMetadataPDF(t *testing.T) {
	pdf := []byte("%PDF-1.7\n1 0 obj << /Author (Alice Analyst) /Creator (LibreOffice) /CreationDate (D:20260101120000Z) >> endobj\n%%EOF\n%%EOF\n")
	kind, fields, notes := extractMediaMetadata("report.pdf", pdf)
	if kind != "pdf" {
		t.Fatalf("got kind %q, want pdf", kind)
	}
	if fields["pdf.author"] != "Alice Analyst" {
		t.Errorf("pdf.author = %q", fields["pdf.author"])
	}
	if fields["pdf.creator"] != "LibreOffice" {
		t.Errorf("pdf.creator = %q", fields["pdf.creator"])
	}
	if len(notes) == 0 || !strings.Contains(notes[0], "incremental updates") {
		t.Errorf("expected incremental updates note, got %v", notes)
	}
}

func TestExtractMediaMetadataOOXML(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("docProps/core.xml")
	_, _ = f.Write([]byte(`<?xml version="1.0"?><cp:coreProperties><dc:creator>Bob</dc:creator><cp:lastModifiedBy>Carol</cp:lastModifiedBy><dc:title>Draft</dc:title></cp:coreProperties>`))
	c, _ := zw.Create("word/comments.xml")
	_, _ = c.Write([]byte(`<w:comments/>`))
	_ = zw.Close()

	kind, fields, notes := extractMediaMetadata("notes.docx", buf.Bytes())
	if kind != "ooxml" {
		t.Fatalf("got kind %q, want ooxml", kind)
	}
	if fields["ooxml.core.creator"] != "Bob" || fields["ooxml.core.lastmodifiedby"] != "Carol" {
		t.Errorf("unexpected fields: %+v", fields)
	}
	if len(notes) == 0 || !strings.Contains(notes[0], "comments") {
		t.Errorf("expected comments note, got %v", notes)
	}
}

func TestExtractMediaMetadataJPEGExifGPS(t *testing.T) {
	// Minimal little-endian TIFF with IFD0: Make="AcmeCam", GPSIFD pointer
	tiff := new(bytes.Buffer)
	tiff.WriteString("II")
	_ = binary.Write(tiff, binary.LittleEndian, uint16(42))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(8))
	// IFD0 at offset 8: 2 entries (2 + 24 + 4 = 30 bytes -> ends at 38)
	_ = binary.Write(tiff, binary.LittleEndian, uint16(2))
	// Entry 1: Make (0x010F), ASCII, count 8, offset 38
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x010F))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(2))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(8))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(38))
	// Entry 2: GPSIFD (0x8825), LONG, count 1, offset 46
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x8825))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(4))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(1))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(46))
	// Next IFD = 0
	_ = binary.Write(tiff, binary.LittleEndian, uint32(0))
	// Make string at offset 38 (8 bytes)
	tiff.Write([]byte("AcmeCam\x00"))
	// GPS IFD at offset 46: 4 entries (2 + 48 + 4 = 54 bytes -> ends at 100)
	_ = binary.Write(tiff, binary.LittleEndian, uint16(4))
	// LatRef N
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x0001))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(2))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(2))
	tiff.Write([]byte("N\x00\x00\x00"))
	// Lat DMS at offset 100
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x0002))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(5))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(3))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(100))
	// LonRef E
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x0003))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(2))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(2))
	tiff.Write([]byte("E\x00\x00\x00"))
	// Lon DMS at offset 124
	_ = binary.Write(tiff, binary.LittleEndian, uint16(0x0004))
	_ = binary.Write(tiff, binary.LittleEndian, uint16(5))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(3))
	_ = binary.Write(tiff, binary.LittleEndian, uint32(124))
	// Next IFD = 0
	_ = binary.Write(tiff, binary.LittleEndian, uint32(0))
	// Lat: 47° 22' 36.84"
	for _, r := range [][2]uint32{{47, 1}, {22, 1}, {3684, 100}} {
		_ = binary.Write(tiff, binary.LittleEndian, r[0])
		_ = binary.Write(tiff, binary.LittleEndian, r[1])
	}
	// Lon: 8° 32' 30.12"
	for _, r := range [][2]uint32{{8, 1}, {32, 1}, {3012, 100}} {
		_ = binary.Write(tiff, binary.LittleEndian, r[0])
		_ = binary.Write(tiff, binary.LittleEndian, r[1])
	}

	app1 := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	jpeg := new(bytes.Buffer)
	jpeg.Write([]byte{0xFF, 0xD8, 0xFF, 0xE1})
	_ = binary.Write(jpeg, binary.BigEndian, uint16(len(app1)+2))
	jpeg.Write(app1)
	jpeg.Write([]byte{0xFF, 0xD9})

	kind, fields, _ := extractMediaMetadata("photo.jpg", jpeg.Bytes())
	if kind != "jpeg" {
		t.Fatalf("got kind %q, want jpeg", kind)
	}
	if fields["exif.make"] != "AcmeCam" {
		t.Errorf("exif.make = %q", fields["exif.make"])
	}
	if !strings.HasPrefix(fields["gps.decimal"], "47.3769") {
		t.Errorf("gps.decimal = %q", fields["gps.decimal"])
	}
	if dec, ok := dmsToDecimal([]float64{10, 30, 0}, "W"); !ok || math.Abs(dec-(-10.5)) > 1e-6 {
		t.Errorf("dmsToDecimal W = %v, %v", dec, ok)
	}
}
