package sift

import (
	"fmt"
	"strings"
)

const odtWidthCm = 17.0

const odfNS = `xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"`

// odtBuild collects the automatic styles a body needs as it is written.
type odtBuild struct {
	d      *reportDoc
	body   strings.Builder
	tbl    strings.Builder
	fills  map[string]bool
	tables int
}

func (d *reportDoc) odt() ([]byte, error) {
	o := &odtBuild{d: d, fills: map[string]bool{}}
	o.cover()
	for _, blk := range d.Blocks {
		switch blk.Kind {
		case bkHeading:
			fmt.Fprintf(&o.body, `<text:h text:style-name="Heading_20_%d" text:outline-level="%d">%s</text:h>`, blk.Level, blk.Level, odtText(blk.Text))
		case bkPara:
			for _, para := range strings.Split(blk.Text, "\n\n") {
				fmt.Fprintf(&o.body, `<text:p text:style-name="Text_20_body">%s</text:p>`, odtText(para))
			}
		case bkBullets:
			if blk.Numbered {
				for i, it := range blk.Items {
					fmt.Fprintf(&o.body, `<text:p text:style-name="Numbered">%s<text:tab/>%s</text:p>`, listLabel(blk, i), odtText(it))
				}
				break
			}
			o.body.WriteString(`<text:list text:style-name="LBullet">`)
			for _, it := range blk.Items {
				fmt.Fprintf(&o.body, `<text:list-item><text:p text:style-name="Text_20_body">%s</text:p></text:list-item>`, odtText(it))
			}
			o.body.WriteString("</text:list>")
		case bkCode:
			for _, line := range strings.Split(blk.Text, "\n") {
				fmt.Fprintf(&o.body, `<text:p text:style-name="Preformatted_20_Text">%s</text:p>`, odtText(line))
			}
		case bkPageBreak:
			o.body.WriteString(`<text:p text:style-name="PB"/>`)
		case bkTable:
			o.table(blk, 0, false)
		}
	}
	var auto strings.Builder
	auto.WriteString(`<style:style style:name="PB" style:family="paragraph" style:parent-style-name="Standard" style:master-page-name="Standard"><style:paragraph-properties fo:break-before="page"/></style:style>`)
	auto.WriteString(`<style:style style:name="CoverStart" style:family="paragraph" style:parent-style-name="Title" style:master-page-name="Cover"><style:paragraph-properties fo:margin-top="5cm"/></style:style>`)
	auto.WriteString(`<style:style style:name="CoverTop" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0cm" fo:margin-bottom="0cm"/></style:style><style:style style:name="CoverKV" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0.08cm" fo:margin-bottom="0.08cm"><style:tab-stops><style:tab-stop style:position="3.6cm"/></style:tab-stops></style:paragraph-properties><style:text-properties fo:font-size="10pt"/></style:style>`)
	auto.WriteString(`<style:style style:name="TB" style:family="text"><style:text-properties fo:font-weight="bold"/></style:style>`)
	auto.WriteString(`<style:style style:name="TWB" style:family="text"><style:text-properties fo:font-weight="bold" fo:color="#ffffff"/></style:style>`)
	auto.WriteString(`<style:style style:name="TW" style:family="text"><style:text-properties fo:color="#ffffff"/></style:style>`)
	auto.WriteString(`<text:list-style style:name="LBullet"><text:list-level-style-bullet text:level="1" text:bullet-char="•"><style:list-level-properties text:list-level-position-and-space-mode="label-alignment"><style:list-level-label-alignment text:label-followed-by="listtab" text:list-tab-stop-position="0.9cm" fo:text-indent="-0.5cm" fo:margin-left="0.9cm"/></style:list-level-properties></text:list-level-style-bullet></text:list-style>`)
	for fill := range o.fills {
		fmt.Fprintf(&auto, `<style:style style:name="Cell%s" style:family="table-cell"><style:table-cell-properties fo:background-color="#%s" fo:padding="0.1cm" fo:border="0.5pt solid #bfbfbf"/></style:style>`, fill, fill)
	}
	auto.WriteString(`<style:style style:name="CellPlain" style:family="table-cell"><style:table-cell-properties fo:padding="0.1cm" fo:border="0.5pt solid #bfbfbf"/></style:style>`)
	auto.WriteString(o.tbl.String())
	content := xmlHeader + `<office:document-content ` + odfNS + ` office:version="1.2"><office:automatic-styles>` + auto.String() +
		`</office:automatic-styles><office:body><office:text>` + o.body.String() + `</office:text></office:body></office:document-content>`
	stylesXML := xmlHeader + `<office:document-styles ` + odfNS + ` office:version="1.2">` + d.Theme.expandODT(odtStylesXML(d)) + `</office:document-styles>`
	meta := xmlHeader + `<office:document-meta ` + odfNS + ` office:version="1.2"><office:meta><dc:title>` + xmlText(d.Title) +
		`</dc:title><meta:initial-creator>sift-code</meta:initial-creator><meta:creation-date>` + d.Created.UTC().Format("2006-01-02T15:04:05") + `</meta:creation-date></office:meta></office:document-meta>`
	manifest := xmlHeader + `<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>` + d.logoManifest() + `</manifest:manifest>`
	parts := [][2]string{
		{"mimetype", "application/vnd.oasis.opendocument.text"},
		{"META-INF/manifest.xml", manifest},
		{"content.xml", content},
		{"styles.xml", stylesXML},
		{"meta.xml", meta},
	}
	if d.Logo != nil {
		parts = append(parts, [2]string{"Pictures/logo." + d.Logo.ext(), string(d.Logo.Data)})
	}
	return zipParts(parts, map[string]bool{"mimetype": true}, d.Created)
}

func (d *reportDoc) logoManifest() string {
	if d.Logo == nil {
		return ""
	}
	return `<manifest:file-entry manifest:full-path="Pictures/logo.` + d.Logo.ext() + `" manifest:media-type="` + d.Logo.mime() + `"/>`
}

func (t *reportTheme) expandODT(s string) string {
	h1 := `fo:border-bottom="0.75pt solid #` + t.Primary + `" fo:padding-bottom="0.05cm"`
	if t.H1 == "bar" {
		h1 = `fo:border-left="3pt solid #` + t.Accent + `" fo:padding-left="0.25cm"`
	}
	return strings.NewReplacer("{{H1}}", h1, "{{PRIMARY}}", t.Primary, "{{SECONDARY}}", t.Secondary, "{{ACCENT}}", t.Accent,
		"{{BODYFONT}}", t.BodyFont, "{{HEADFONT}}", t.HeadFont).Replace(s)
}

// odtText escapes text for a paragraph. ODF collapses plain whitespace, so a
// run of spaces (or any space at a line start) becomes an explicit element.
func odtText(s string) string {
	var b strings.Builder
	run, atStart := 0, true
	flush := func() {
		switch {
		case run == 0:
		case run == 1 && !atStart:
			b.WriteByte(' ')
		default:
			fmt.Fprintf(&b, `<text:s text:c="%d"/>`, run)
		}
		run = 0
	}
	for _, r := range s {
		if r == ' ' {
			run++
			continue
		}
		flush()
		atStart = false
		switch r {
		case '\n':
			b.WriteString("<text:line-break/>")
			atStart = true
		case '\t':
			b.WriteString("<text:tab/>")
			atStart = true
		default:
			b.WriteString(xmlText(string(r)))
		}
	}
	flush()
	return b.String()
}

func odtStylesXML(d *reportDoc) string {
	return `<office:styles>
<style:default-style style:family="paragraph"><style:paragraph-properties fo:margin-bottom="0.15cm"/><style:text-properties fo:font-family="{{BODYFONT}}" fo:font-size="10.5pt" fo:language="en" fo:country="GB"/></style:default-style>
<style:style style:name="Standard" style:family="paragraph" style:class="text"/>
<style:style style:name="Text_20_body" style:display-name="Text body" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0cm" fo:margin-bottom="0.2cm" fo:line-height="115%"/></style:style>
<style:style style:name="Numbered" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-left="0.9cm" fo:text-indent="-0.6cm" fo:margin-top="0cm" fo:margin-bottom="0.1cm"><style:tab-stops><style:tab-stop style:position="0cm"/></style:tab-stops></style:paragraph-properties></style:style>
<style:style style:name="Title" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-bottom="0.4cm"/><style:text-properties fo:font-family="{{HEADFONT}}" fo:font-size="30pt" fo:font-weight="bold" fo:color="#{{PRIMARY}}"/></style:style>
<style:style style:name="Subtitle" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-bottom="0.8cm"/><style:text-properties fo:font-size="15pt" fo:color="#595959"/></style:style>
<style:style style:name="Classification" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-bottom="0.8cm"/><style:text-properties fo:font-weight="bold" fo:color="#c00000" fo:letter-spacing="0.05cm"/></style:style>
<style:style style:name="Rule" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0cm" fo:margin-bottom="0.6cm" fo:border-bottom="2pt solid #{{ACCENT}}" fo:line-height="0.1cm"/></style:style>
<style:style style:name="Heading_20_1" style:display-name="Heading 1" style:family="paragraph" style:parent-style-name="Standard" style:next-style-name="Text_20_body" style:default-outline-level="1"><style:paragraph-properties fo:margin-top="0.6cm" fo:margin-bottom="0.25cm" fo:keep-with-next="always" {{H1}}/><style:text-properties fo:font-family="{{HEADFONT}}" fo:font-size="17pt" fo:font-weight="bold" fo:color="#{{PRIMARY}}"/></style:style>
<style:style style:name="Heading_20_2" style:display-name="Heading 2" style:family="paragraph" style:parent-style-name="Standard" style:next-style-name="Text_20_body" style:default-outline-level="2"><style:paragraph-properties fo:margin-top="0.5cm" fo:margin-bottom="0.15cm" fo:keep-with-next="always"/><style:text-properties fo:font-family="{{HEADFONT}}" fo:font-size="13.5pt" fo:font-weight="bold" fo:color="#{{SECONDARY}}"/></style:style>
<style:style style:name="Heading_20_3" style:display-name="Heading 3" style:family="paragraph" style:parent-style-name="Standard" style:next-style-name="Text_20_body" style:default-outline-level="3"><style:paragraph-properties fo:margin-top="0.35cm" fo:margin-bottom="0.1cm" fo:keep-with-next="always"/><style:text-properties fo:font-size="11.5pt" fo:font-weight="bold" fo:color="#404040"/></style:style>
<style:style style:name="Preformatted_20_Text" style:display-name="Preformatted Text" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0cm" fo:margin-bottom="0cm" fo:background-color="#f2f2f2" fo:padding-left="0.15cm"/><style:text-properties fo:font-family="Liberation Mono" fo:font-size="9pt"/></style:style>
<style:style style:name="Table_20_Contents" style:display-name="Table Contents" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-top="0cm" fo:margin-bottom="0cm"/><style:text-properties fo:font-size="9.5pt"/></style:style>
<style:style style:name="Header" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-bottom="0cm" fo:border-bottom="0.75pt solid #{{ACCENT}}" fo:padding-bottom="0.1cm"><style:tab-stops><style:tab-stop style:position="17cm" style:type="right"/></style:tab-stops></style:paragraph-properties><style:text-properties fo:font-size="8.5pt" fo:color="#595959"/></style:style>
<style:style style:name="Footer" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:margin-bottom="0cm"><style:tab-stops><style:tab-stop style:position="17cm" style:type="right"/></style:tab-stops></style:paragraph-properties><style:text-properties fo:font-size="8.5pt" fo:color="#595959"/></style:style>
</office:styles>
<office:automatic-styles><style:page-layout style:name="pm1"><style:page-layout-properties fo:page-width="21cm" fo:page-height="29.7cm" fo:margin-top="1.2cm" fo:margin-bottom="1.5cm" fo:margin-left="2cm" fo:margin-right="2cm"/><style:header-style><style:header-footer-properties fo:min-height="0.5cm" fo:margin-bottom="0.5cm"/></style:header-style><style:footer-style><style:header-footer-properties fo:min-height="0.6cm" fo:margin-top="0.4cm"/></style:footer-style></style:page-layout><style:page-layout style:name="pm0"><style:page-layout-properties fo:page-width="21cm" fo:page-height="29.7cm" fo:margin-top="2cm" fo:margin-bottom="1.5cm" fo:margin-left="2cm" fo:margin-right="2cm"/></style:page-layout></office:automatic-styles>
<office:master-styles><style:master-page style:name="Cover" style:page-layout-name="pm0" style:next-style-name="Standard"/><style:master-page style:name="Standard" style:page-layout-name="pm1"><style:header><text:p text:style-name="Header">` + xmlText(d.Title) + `<text:tab/>` + xmlText(d.HeaderRight) + `</text:p></style:header><style:footer><text:p text:style-name="Footer">` + xmlText(d.Classification) + `<text:tab/>Page <text:page-number text:select-page="current">1</text:page-number> of <text:page-count>1</text:page-count></text:p></style:footer></style:master-page></office:master-styles>`
}

func (o *odtBuild) cover() {
	d, th := o.d, o.d.Theme
	class := strings.ToUpper(d.Classification)
	switch th.Cover {
	case "band", "block":
		height := "8.4cm"
		if th.Cover == "block" {
			height = "23.8cm"
		} else if d.Logo != nil {
			height = "10.8cm"
		}
		titleTop := map[bool]string{true: "3cm", false: "0cm"}[th.Cover == "block"]
		if d.Logo != nil && th.Cover == "block" {
			titleTop = "1.2cm"
		}
		o.tables++
		name := fmt.Sprintf("Tbl%d", o.tables)
		fmt.Fprintf(&o.tbl, `<style:style style:name="%s" style:family="table"><style:table-properties style:width="17cm" table:align="margins"/></style:style><style:style style:name="%s.C0" style:family="table-column"><style:table-column-properties style:column-width="17cm"/></style:style><style:style style:name="%s.R" style:family="table-row"><style:table-row-properties style:row-height="%s" style:use-optimal-row-height="false"/></style:style><style:style style:name="%s.A" style:family="table-cell"><style:table-cell-properties fo:background-color="#%s" fo:padding="0.7cm" style:vertical-align="%s" fo:border="none"/></style:style>`,
			name, name, name, height, name, th.Primary, map[bool]string{true: "top", false: "bottom"}[th.Cover == "block"])
		fmt.Fprintf(&o.body, `<table:table table:name="%s" table:style-name="%s"><table:table-column table:style-name="%s.C0"/><table:table-row table:style-name="%s.R"><table:table-cell table:style-name="%s.A" office:value-type="string">`, name, name, name, name, name)
		fmt.Fprintf(&o.tbl, `<style:style style:name="%sT" style:family="paragraph" style:parent-style-name="Title"><style:paragraph-properties fo:margin-top="%s"/><style:text-properties fo:color="#%s"/></style:style><style:style style:name="%sS" style:family="paragraph" style:parent-style-name="Subtitle"><style:text-properties fo:color="#%s"/></style:style><style:style style:name="%sC" style:family="paragraph" style:parent-style-name="Classification"><style:text-properties fo:color="#%s"/></style:style><style:style style:name="%sK" style:family="text"><style:text-properties fo:font-weight="bold" fo:color="#%s"/></style:style><style:style style:name="%sV" style:family="text"><style:text-properties fo:color="#%s"/></style:style>`,
			name, titleTop, th.CoverText, name, th.CoverMuted, name, th.Accent, name, th.Accent, name, th.CoverText)
		if d.Logo != nil {
			o.body.WriteString(d.Logo.odt())
		}
		fmt.Fprintf(&o.body, `<text:p text:style-name="%sT">%s</text:p>`, name, odtText(d.Title))
		if d.Subtitle != "" {
			fmt.Fprintf(&o.body, `<text:p text:style-name="%sS">%s</text:p>`, name, odtText(d.Subtitle))
		}
		if class != "" {
			fmt.Fprintf(&o.body, `<text:p text:style-name="%sC">%s</text:p>`, name, odtText(class))
		}
		if th.Cover == "block" {
			for _, kv := range d.Cover {
				fmt.Fprintf(&o.body, `<text:p text:style-name="CoverKV"><text:span text:style-name="%sK">%s</text:span><text:tab/><text:span text:style-name="%sV">%s</text:span></text:p>`, name, odtText(kv[0]), name, odtText(kv[1]))
			}
		}
		o.body.WriteString("</table:table-cell></table:table-row></table:table>")
		if th.Cover == "band" {
			o.body.WriteString(`<text:p text:style-name="CoverTop"/>`)
			o.table(docBlock{Kind: bkTable, Widths: []int{1, 3}, Rows: d.coverRows()}, 0, false)
		}
	default:
		if d.Logo != nil {
			o.body.WriteString(d.Logo.odt())
		}
		fmt.Fprintf(&o.body, `<text:p text:style-name="CoverStart">%s</text:p><text:p text:style-name="Rule"/>`, odtText(d.Title))
		if d.Subtitle != "" {
			fmt.Fprintf(&o.body, `<text:p text:style-name="Subtitle">%s</text:p>`, odtText(d.Subtitle))
		}
		if class != "" {
			fmt.Fprintf(&o.body, `<text:p text:style-name="Classification">%s</text:p>`, odtText(class))
		}
		o.table(docBlock{Kind: bkTable, Widths: []int{1, 3}, Rows: d.coverRows()}, 0, false)
	}
	o.body.WriteString(`<text:p text:style-name="PB"/>`)
}

func (o *odtBuild) table(blk docBlock, _ int, _ bool) {
	o.tables++
	name := fmt.Sprintf("Tbl%d", o.tables)
	n := len(blk.Head)
	if n == 0 && len(blk.Rows) > 0 {
		n = len(blk.Rows[0])
	}
	widths := scaleWidths(blk.Widths, n, 1000)
	fmt.Fprintf(&o.tbl, `<style:style style:name="%s" style:family="table"><style:table-properties style:width="%.2fcm" table:align="margins"/></style:style>`, name, odtWidthCm)
	fmt.Fprintf(&o.body, `<table:table table:name="%s" table:style-name="%s">`, name, name)
	for i, w := range widths {
		fmt.Fprintf(&o.tbl, `<style:style style:name="%s.C%d" style:family="table-column"><style:table-column-properties style:column-width="%.3fcm"/></style:style>`, name, i, odtWidthCm*float64(w)/1000)
		fmt.Fprintf(&o.body, `<table:table-column table:style-name="%s.C%d"/>`, name, i)
	}
	row := func(cells []docCell) {
		o.body.WriteString("<table:table-row>")
		for i := 0; i < n; i++ {
			c := docCell{}
			if i < len(cells) {
				c = cells[i]
			}
			cellStyle := "CellPlain"
			if c.Fill != "" {
				o.fills[c.Fill] = true
				cellStyle = "Cell" + c.Fill
			}
			text := odtText(c.Text)
			switch white := c.Fill != "" && textOnFill(c.Fill) == "FFFFFF"; {
			case white && c.Bold:
				text = `<text:span text:style-name="TWB">` + text + "</text:span>"
			case white:
				text = `<text:span text:style-name="TW">` + text + "</text:span>"
			case c.Bold:
				text = `<text:span text:style-name="TB">` + text + "</text:span>"
			}
			fmt.Fprintf(&o.body, `<table:table-cell table:style-name="%s" office:value-type="string"><text:p text:style-name="Table_20_Contents">%s</text:p></table:table-cell>`, cellStyle, text)
		}
		o.body.WriteString("</table:table-row>")
	}
	head, rows := o.d.tableRows(blk)
	if len(head) > 0 {
		o.body.WriteString("<table:table-header-rows>")
		row(head)
		o.body.WriteString("</table:table-header-rows>")
	}
	for _, r := range rows {
		row(r)
	}
	o.body.WriteString("</table:table>")
}
