package sift

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// textOnFill picks black or white text for a cell background by luminance.
func textOnFill(fill string) string {
	if len(fill) != 6 {
		return "000000"
	}
	n, err := strconv.ParseUint(fill, 16, 32)
	if err != nil {
		return "000000"
	}
	r, g, b := float64(n>>16&0xff), float64(n>>8&0xff), float64(n&0xff)
	if 0.299*r+0.587*g+0.114*b > 150 {
		return "000000"
	}
	return "FFFFFF"
}

func listLabel(blk docBlock, i int) string {
	if blk.Numbered {
		return fmt.Sprintf("%d.", i+1)
	}
	return "•"
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// zipParts writes parts in order with a fixed timestamp, so the same report
// produces the same bytes. A part named in stored is not compressed.
func zipParts(parts [][2]string, stored map[string]bool, at time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		method := zip.Deflate
		if stored[p[0]] {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: p[0], Method: method, Modified: at})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(p[1])); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func scaleWidths(rel []int, n, total int) []int {
	if len(rel) != n {
		rel = make([]int, n)
		for i := range rel {
			rel[i] = 1
		}
	}
	sum := 0
	for _, w := range rel {
		sum += w
	}
	out := make([]int, n)
	used := 0
	for i, w := range rel {
		out[i] = total * w / sum
		used += out[i]
	}
	out[n-1] += total - used
	return out
}

// tableRows returns the header cells & body rows with the theme's header fill &
// alternate-row shading applied to cells that carry no fill of their own.
func (d *reportDoc) tableRows(blk docBlock) (head []docCell, rows [][]docCell) {
	th := d.Theme
	for _, h := range blk.Head {
		head = append(head, docCell{Text: h, Fill: th.HeadFill, Bold: true})
	}
	for i, r := range blk.Rows {
		row := make([]docCell, len(r))
		copy(row, r)
		if len(blk.Head) > 0 {
			for j := range row {
				if row[j].Fill == "" {
					row[j].Fill = th.zebra(i)
				}
			}
		}
		rows = append(rows, row)
	}
	return head, rows
}

func (d *reportDoc) coverRows() [][]docCell {
	rows := make([][]docCell, len(d.Cover))
	for i, kv := range d.Cover {
		rows[i] = []docCell{{Text: kv[0], Bold: true, Fill: d.Theme.KeyFill}, {Text: kv[1]}}
	}
	return rows
}

const xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

const docxTextWidth = 9638

func (d *reportDoc) docx() ([]byte, error) {
	var body strings.Builder
	d.docxCover(&body)
	for _, blk := range d.Blocks {
		switch blk.Kind {
		case bkHeading:
			fmt.Fprintf(&body, `<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr>%s</w:p>`, blk.Level, docxRun(blk.Text, ""))
		case bkPara:
			for _, line := range strings.Split(blk.Text, "\n\n") {
				fmt.Fprintf(&body, "<w:p>%s</w:p>", docxRun(line, ""))
			}
		case bkBullets:
			for i, it := range blk.Items {
				fmt.Fprintf(&body, `<w:p><w:pPr><w:pStyle w:val="Bullet"/></w:pPr><w:r><w:t>%s</w:t></w:r><w:r><w:tab/></w:r>%s</w:p>`, listLabel(blk, i), docxRun(it, ""))
			}
		case bkCode:
			for _, line := range strings.Split(blk.Text, "\n") {
				fmt.Fprintf(&body, `<w:p><w:pPr><w:pStyle w:val="CodeBlock"/></w:pPr>%s</w:p>`, docxRun(line, ""))
			}
		case bkPageBreak:
			body.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
		case bkTable:
			d.docxTable(&body, blk)
		}
	}
	const wns = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`
	doc := xmlHeader + `<w:document ` + wns + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:body>` +
		body.String() + `<w:sectPr><w:headerReference w:type="default" r:id="rId3"/><w:headerReference w:type="first" r:id="rId4"/><w:footerReference w:type="default" r:id="rId2"/><w:footerReference w:type="first" r:id="rId5"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1304" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/><w:titlePg/></w:sectPr></w:body></w:document>`
	tabs := `<w:tabs><w:tab w:val="clear" w:pos="4513"/><w:tab w:val="clear" w:pos="9026"/><w:tab w:val="right" w:pos="9638"/></w:tabs>`
	footer := xmlHeader + `<w:ftr ` + wns + `><w:p><w:pPr><w:pStyle w:val="Footer"/>` + tabs + `</w:pPr><w:r><w:t>` +
		xmlText(d.Classification) + `</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t xml:space="preserve">Page </w:t></w:r><w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple><w:r><w:t xml:space="preserve"> of </w:t></w:r><w:fldSimple w:instr=" NUMPAGES "><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>`
	header := xmlHeader + `<w:hdr ` + wns + `><w:p><w:pPr><w:pStyle w:val="Header"/>` + tabs + `</w:pPr><w:r><w:t>` + xmlText(d.Title) + `</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t>` + xmlText(d.HeaderRight) + `</w:t></w:r></w:p></w:hdr>`
	emptyHeader := xmlHeader + `<w:hdr ` + wns + `><w:p/></w:hdr>`
	emptyFooter := xmlHeader + `<w:ftr ` + wns + `><w:p/></w:ftr>`
	created := d.Created.UTC().Format(time.RFC3339)
	override := func(part, kind string) string {
		return `<Override PartName="/` + part + `" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.` + kind + `+xml"/>`
	}
	rel := func(id, kind, target string) string {
		return `<Relationship Id="` + id + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/` + kind + `" Target="` + target + `"/>`
	}
	parts := [][2]string{
		{"[Content_Types].xml", xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` + d.logoContentType() +
			override("word/document.xml", "document.main") + override("word/styles.xml", "styles") + override("word/footer1.xml", "footer") + override("word/footer2.xml", "footer") +
			override("word/header1.xml", "header") + override("word/header2.xml", "header") +
			`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>`},
		{"_rels/.rels", xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>`},
		{"word/document.xml", doc},
		{"word/_rels/document.xml.rels", xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + rel("rId1", "styles", "styles.xml") + rel("rId2", "footer", "footer1.xml") +
			rel("rId3", "header", "header1.xml") + rel("rId4", "header", "header2.xml") + rel("rId5", "footer", "footer2.xml") + d.logoRel(rel) + `</Relationships>`},
		{"word/styles.xml", d.Theme.expand(docxStyles)},
		{"word/footer1.xml", footer},
		{"word/footer2.xml", emptyFooter},
		{"word/header1.xml", header},
		{"word/header2.xml", emptyHeader},
		{"docProps/core.xml", xmlHeader + `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>` + xmlText(d.Title) + `</dc:title><dc:creator>sift-code</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">` + created + `</dcterms:created></cp:coreProperties>`},
		{"docProps/app.xml", xmlHeader + `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>sift-code</Application></Properties>`},
	}
	if d.Logo != nil {
		parts = append(parts, [2]string{"word/media/logo." + d.Logo.ext(), string(d.Logo.Data)})
	}
	return zipParts(parts, nil, d.Created)
}

// logoRel is the relationship that points the cover picture at its media part.
func (d *reportDoc) logoRel(rel func(id, kind, target string) string) string {
	if d.Logo == nil {
		return ""
	}
	return rel("rId6", "image", "media/logo."+d.Logo.ext())
}

func (d *reportDoc) logoContentType() string {
	if d.Logo == nil {
		return ""
	}
	return `<Default Extension="` + d.Logo.ext() + `" ContentType="` + d.Logo.mime() + `"/>`
}

// docxRun renders text as runs, turning newlines & tabs into breaks & tabs.
func docxRun(text, props string) string {
	var b strings.Builder
	rpr := ""
	if props != "" {
		rpr = "<w:rPr>" + props + "</w:rPr>"
	}
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			fmt.Fprintf(&b, "<w:r>%s<w:br/></w:r>", rpr)
		}
		for j, seg := range strings.Split(line, "\t") {
			if j > 0 {
				fmt.Fprintf(&b, "<w:r>%s<w:tab/></w:r>", rpr)
			}
			if seg != "" {
				fmt.Fprintf(&b, `<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>`, rpr, xmlText(seg))
			}
		}
	}
	return b.String()
}

func docxColour(c string) string { return `<w:color w:val="` + c + `"/>` }

func (d *reportDoc) docxCover(b *strings.Builder) {
	th := d.Theme
	para := func(style, props, text string, spacing string) {
		fmt.Fprintf(b, `<w:p><w:pPr><w:pStyle w:val="%s"/>%s</w:pPr>%s</w:p>`, style, spacing, docxRun(text, props))
	}
	class := strings.ToUpper(d.Classification)
	switch th.Cover {
	case "band", "block":
		height, before := 4900, 0
		if th.Cover == "block" {
			height, before = 13600, 3200
		}
		if d.Logo != nil {
			height += map[bool]int{true: 0, false: 1400}[th.Cover == "block"]
			if th.Cover == "block" {
				before = 1900
			}
		}
		fmt.Fprintf(b, `<w:tbl><w:tblPr><w:tblW w:w="9638" w:type="dxa"/><w:tblInd w:w="320" w:type="dxa"/><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="200" w:type="dxa"/><w:left w:w="400" w:type="dxa"/><w:bottom w:w="300" w:type="dxa"/><w:right w:w="400" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid><w:gridCol w:w="9638"/></w:tblGrid><w:tr><w:trPr><w:cantSplit/><w:trHeight w:val="%d" w:hRule="exact"/></w:trPr><w:tc><w:tcPr><w:tcW w:w="9638" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="%s"/><w:vAlign w:val="%s"/></w:tcPr>`, height, th.Primary, map[bool]string{true: "top", false: "bottom"}[th.Cover == "block"])
		if d.Logo != nil {
			b.WriteString(d.Logo.docx(240))
		}
		sp := fmt.Sprintf(`<w:spacing w:before="%d" w:after="120"/>`, before)
		para("Title", docxColour(th.CoverText), d.Title, sp)
		if d.Subtitle != "" {
			para("Subtitle", docxColour(th.CoverMuted), d.Subtitle, "")
		}
		if class != "" {
			para("Classification", docxColour(th.Accent), class, "")
		}
		if th.Cover == "block" {
			for _, kv := range d.Cover {
				fmt.Fprintf(b, `<w:p><w:pPr><w:pStyle w:val="Cell"/><w:tabs><w:tab w:val="left" w:pos="2000"/></w:tabs><w:spacing w:before="60" w:after="60"/></w:pPr>%s%s</w:p>`, docxRun(kv[0]+"\t", `<w:b/>`+docxColour(th.Accent)+`<w:sz w:val="20"/>`), docxRun(kv[1], docxColour(th.CoverText)+`<w:sz w:val="20"/>`))
			}
		}
		b.WriteString(`</w:tc></w:tr></w:tbl>`)
		if th.Cover == "band" {
			b.WriteString(`<w:p><w:pPr><w:spacing w:before="600" w:after="0"/></w:pPr></w:p>`)
			d.docxTable(b, docBlock{Kind: bkTable, Widths: []int{1, 3}, Rows: d.coverRows()})
		}
	default:
		if d.Logo != nil {
			b.WriteString(d.Logo.docx(0))
		}
		para("Title", "", d.Title, `<w:spacing w:before="2400"/>`)
		fmt.Fprintf(b, `<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="24" w:space="1" w:color="%s"/></w:pBdr><w:spacing w:after="240" w:line="120" w:lineRule="exact"/></w:pPr></w:p>`, th.Accent)
		if d.Subtitle != "" {
			para("Subtitle", "", d.Subtitle, "")
		}
		if class != "" {
			para("Classification", "", class, "")
		}
		d.docxTable(b, docBlock{Kind: bkTable, Widths: []int{1, 3}, Rows: d.coverRows()})
	}
	b.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
}

func (d *reportDoc) docxTable(b *strings.Builder, blk docBlock) {
	n := len(blk.Head)
	if n == 0 && len(blk.Rows) > 0 {
		n = len(blk.Rows[0])
	}
	widths := scaleWidths(blk.Widths, n, docxTextWidth)
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="9638" w:type="dxa"/><w:tblBorders>`)
	for _, side := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		fmt.Fprintf(b, `<w:%s w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>`, side)
	}
	b.WriteString(`</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>`)
	for _, w := range widths {
		fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, w)
	}
	b.WriteString("</w:tblGrid>")
	row := func(cells []docCell, header bool) {
		b.WriteString("<w:tr><w:trPr><w:cantSplit/>")
		if header {
			b.WriteString("<w:tblHeader/>")
		}
		b.WriteString("</w:trPr>")
		for i := 0; i < n; i++ {
			c := docCell{}
			if i < len(cells) {
				c = cells[i]
			}
			fmt.Fprintf(b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, widths[i])
			props := ""
			if c.Fill != "" {
				fmt.Fprintf(b, `<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, c.Fill)
				if textOnFill(c.Fill) == "FFFFFF" {
					props += docxColour("FFFFFF")
				}
			}
			if c.Bold {
				props = "<w:b/>" + props
			}
			fmt.Fprintf(b, `</w:tcPr><w:p><w:pPr><w:pStyle w:val="Cell"/></w:pPr>%s</w:p></w:tc>`, docxRun(c.Text, props))
		}
		b.WriteString("</w:tr>")
	}
	head, rows := d.tableRows(blk)
	if len(head) > 0 {
		row(head, true)
	}
	for _, r := range rows {
		row(r, false)
	}
	b.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:after="0" w:line="120" w:lineRule="exact"/></w:pPr></w:p>`)
}

const docxStyles = xmlHeader + `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="{{BODYFONT}}" w:hAnsi="{{BODYFONT}}" w:eastAsia="{{BODYFONT}}" w:cs="{{BODYFONT}}"/><w:sz w:val="21"/><w:szCs w:val="21"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="200" w:line="240" w:lineRule="auto"/></w:pPr><w:rPr><w:rFonts w:ascii="{{HEADFONT}}" w:hAnsi="{{HEADFONT}}" w:cs="{{HEADFONT}}"/><w:b/><w:color w:val="{{PRIMARY}}"/><w:sz w:val="60"/><w:szCs w:val="60"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="300"/></w:pPr><w:rPr><w:color w:val="595959"/><w:sz w:val="30"/><w:szCs w:val="30"/></w:rPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="Classification"><w:name w:val="Classification"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="300"/></w:pPr><w:rPr><w:b/><w:color w:val="C00000"/><w:spacing w:val="40"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/>{{H1BORDER}}<w:spacing w:before="360" w:after="140"/>{{H1IND}}<w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:rFonts w:ascii="{{HEADFONT}}" w:hAnsi="{{HEADFONT}}" w:cs="{{HEADFONT}}"/><w:b/><w:color w:val="{{PRIMARY}}"/><w:sz w:val="34"/><w:szCs w:val="34"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="280" w:after="100"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:rFonts w:ascii="{{HEADFONT}}" w:hAnsi="{{HEADFONT}}" w:cs="{{HEADFONT}}"/><w:b/><w:color w:val="{{SECONDARY}}"/><w:sz w:val="27"/><w:szCs w:val="27"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:color w:val="404040"/><w:sz w:val="23"/><w:szCs w:val="23"/></w:rPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="Bullet"><w:name w:val="Report Bullet"/><w:basedOn w:val="Normal"/><w:pPr><w:tabs><w:tab w:val="left" w:pos="567"/></w:tabs><w:spacing w:after="60"/><w:ind w:left="567" w:hanging="283"/></w:pPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="CodeBlock"><w:name w:val="Report Code"/><w:basedOn w:val="Normal"/><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:ind w:left="113"/></w:pPr><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="Cell"><w:name w:val="Report Table Cell"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr><w:rPr><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Header"><w:name w:val="header"/><w:basedOn w:val="Normal"/><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="4" w:color="{{ACCENT}}"/></w:pBdr><w:tabs><w:tab w:val="center" w:pos="4513"/><w:tab w:val="right" w:pos="9026"/></w:tabs><w:spacing w:after="0"/></w:pPr><w:rPr><w:color w:val="595959"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Footer"><w:name w:val="footer"/><w:basedOn w:val="Normal"/><w:pPr><w:tabs><w:tab w:val="center" w:pos="4513"/><w:tab w:val="right" w:pos="9026"/></w:tabs><w:spacing w:after="0"/></w:pPr><w:rPr><w:color w:val="595959"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr></w:style>
</w:styles>`
