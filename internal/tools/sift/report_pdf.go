package sift

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

const (
	pdfPageW  = 595.28
	pdfPageH  = 841.89
	pdfMargin = 56.7
	pdfBottom = 66.0
	pdfTextW  = pdfPageW - 2*pdfMargin
)

// pdfFont is one embedded TrueType face addressed by glyph id (Identity-H), so
// any character the face has is drawn & copies back out as text.
type pdfFont struct {
	res, name string
	ttf       []byte
	f         *sfnt.Font
	upem      float64
	mono      bool
	buf       sfnt.Buffer
	adv       map[sfnt.GlyphIndex]float64
	used      map[sfnt.GlyphIndex]rune
	ascent    float64
	descent   float64
}

func newPDFFont(res, name string, ttf []byte, mono bool) (*pdfFont, error) {
	f, err := sfnt.Parse(ttf)
	if err != nil {
		return nil, err
	}
	pf := &pdfFont{res: res, name: name, ttf: ttf, f: f, upem: float64(f.UnitsPerEm()), mono: mono,
		adv: map[sfnt.GlyphIndex]float64{}, used: map[sfnt.GlyphIndex]rune{}}
	m, err := f.Metrics(&pf.buf, fixed.I(int(pf.upem)), font.HintingNone)
	if err != nil {
		return nil, err
	}
	pf.ascent, pf.descent = float64(m.Ascent)/64*1000/pf.upem, float64(m.Descent)/64*1000/pf.upem
	return pf, nil
}

// glyph maps a rune to a glyph, falling back to '?' for one the face lacks.
func (p *pdfFont) glyph(r rune) sfnt.GlyphIndex {
	g, err := p.f.GlyphIndex(&p.buf, r)
	if err != nil || g == 0 {
		if r == '?' {
			return 0
		}
		return p.glyph('?')
	}
	return g
}

func (p *pdfFont) advance(g sfnt.GlyphIndex) float64 {
	if w, ok := p.adv[g]; ok {
		return w
	}
	a, err := p.f.GlyphAdvance(&p.buf, g, fixed.I(int(p.upem)), font.HintingNone)
	w := 500.0
	if err == nil {
		w = float64(a) / 64 * 1000 / p.upem
	}
	p.adv[g] = w
	return w
}

func (p *pdfFont) width(s string, size float64) float64 {
	w := 0.0
	for _, r := range s {
		w += p.advance(p.glyph(r))
	}
	return w * size / 1000
}

func (p *pdfFont) hex(s string) string {
	var b strings.Builder
	for _, r := range s {
		g := p.glyph(r)
		if _, ok := p.used[g]; !ok {
			p.used[g] = r
		}
		fmt.Fprintf(&b, "%04X", uint16(g))
	}
	return b.String()
}

// wrap breaks text to a width, splitting a word only when it is wider than a whole line.
func (p *pdfFont) wrap(text string, size, width float64) []string {
	var out []string
	for _, para := range strings.Split(strings.ReplaceAll(text, "\t", "    "), "\n") {
		line, lw := "", 0.0
		emit := func() {
			out = append(out, line)
			line, lw = "", 0
		}
		for _, word := range splitKeepSpaces(para) {
			ww := p.width(word, size)
			if lw+ww <= width || line == "" && ww <= width {
				line += word
				lw += ww
				continue
			}
			if strings.TrimSpace(word) == "" {
				continue
			}
			if line != "" {
				emit()
				if ww <= width {
					line, lw = word, ww
					continue
				}
			}
			for _, r := range word {
				cw := p.width(string(r), size)
				if lw+cw > width && line != "" {
					emit()
				}
				line += string(r)
				lw += cw
			}
		}
		out = append(out, line)
	}
	return out
}

func splitKeepSpaces(s string) []string {
	var out []string
	start := 0
	for i := 1; i <= len(s); i++ {
		if i == len(s) || (s[i] == ' ') != (s[i-1] == ' ') {
			out = append(out, s[start:i])
			start = i
		}
	}
	if len(s) == 0 {
		return nil
	}
	return out
}

type pdfBuilder struct {
	d               *reportDoc
	reg, bold, mono *pdfFont
	pages           []*bytes.Buffer
	cur             *bytes.Buffer
	y               float64
}

func rgb(hexColour string) string {
	var r, g, b int
	if _, err := fmt.Sscanf(hexColour, "%02x%02x%02x", &r, &g, &b); err != nil {
		return "0 0 0"
	}
	return fmt.Sprintf("%.3f %.3f %.3f", float64(r)/255, float64(g)/255, float64(b)/255)
}

func (d *reportDoc) pdf() ([]byte, error) {
	var err error
	pb := &pdfBuilder{d: d}
	if pb.reg, err = newPDFFont("F1", "GoRegular", goregular.TTF, false); err != nil {
		return nil, err
	}
	if pb.bold, err = newPDFFont("F2", "GoBold", gobold.TTF, false); err != nil {
		return nil, err
	}
	if pb.mono, err = newPDFFont("F3", "GoMono", gomono.TTF, true); err != nil {
		return nil, err
	}
	pb.newPage()
	pb.cover(d)
	for _, blk := range d.Blocks {
		switch blk.Kind {
		case bkHeading:
			pb.heading(blk.Level, blk.Text)
		case bkPara:
			for _, para := range strings.Split(blk.Text, "\n\n") {
				pb.paragraph(para)
			}
		case bkBullets:
			pb.bullets(blk)
		case bkCode:
			pb.code(blk.Text)
		case bkPageBreak:
			pb.newPage()
		case bkTable:
			pb.table(blk)
			pb.y -= 8
		}
	}
	pb.footers(d.Classification)
	return pb.assemble(d)
}

func (pb *pdfBuilder) newPage() {
	pb.cur = &bytes.Buffer{}
	pb.pages = append(pb.pages, pb.cur)
	pb.y = pdfPageH - pdfMargin
}

func (pb *pdfBuilder) ensure(h float64) {
	if pb.y-h < pdfBottom {
		pb.newPage()
	}
}

func (pb *pdfBuilder) text(f *pdfFont, size, x, baseline float64, colour, s string) {
	if s == "" {
		return
	}
	fmt.Fprintf(pb.cur, "BT /%s %.2f Tf %s rg %.2f %.2f Td <%s> Tj ET\n", f.res, size, rgb(colour), x, baseline, f.hex(s))
}

func (pb *pdfBuilder) rect(x, y, w, h float64, fill string) {
	fmt.Fprintf(pb.cur, "%s rg %.2f %.2f %.2f %.2f re f\n", rgb(fill), x, y, w, h)
}

func (pb *pdfBuilder) box(x, y, w, h float64, colour string) {
	fmt.Fprintf(pb.cur, "0.5 w %s RG %.2f %.2f %.2f %.2f re S\n", rgb(colour), x, y, w, h)
}

func (pb *pdfBuilder) cover(d *reportDoc) {
	th := d.Theme
	titleColour, subColour, classColour := th.Primary, "595959", "C00000"
	switch th.Cover {
	case "band":
		pb.rect(0, pdfPageH-300, pdfPageW, 300, th.Primary)
		pb.rect(0, pdfPageH-306, pdfPageW, 6, th.Accent)
		titleColour, subColour, classColour = th.CoverText, th.CoverMuted, th.Accent
		pb.y = pdfPageH - 150
	case "block":
		pb.rect(0, 0, pdfPageW, pdfPageH, th.Primary)
		pb.rect(pdfMargin, pdfPageH-170, 70, 4, th.Accent)
		titleColour, subColour, classColour = th.CoverText, th.CoverMuted, th.Accent
		pb.y = pdfPageH - 210
	default:
		pb.y = pdfPageH - 200
	}
	pb.logo(pdfMargin, pdfPageH-pdfMargin)
	for _, line := range pb.bold.wrap(d.Title, 28, pdfTextW) {
		pb.text(pb.bold, 28, pdfMargin, pb.y, titleColour, line)
		pb.y -= 34
	}
	if th.Cover == "rule" {
		pb.rect(pdfMargin, pb.y+2, pdfTextW, 2.5, th.Accent)
		pb.y -= 12
	}
	pb.y -= 6
	for _, line := range pb.reg.wrap(d.Subtitle, 14, pdfTextW) {
		pb.text(pb.reg, 14, pdfMargin, pb.y, subColour, line)
		pb.y -= 19
	}
	if d.Classification != "" {
		pb.y -= 10
		pb.text(pb.bold, 11, pdfMargin, pb.y, classColour, strings.ToUpper(d.Classification))
		pb.y -= 30
	}
	switch {
	case th.Cover == "block":
		pb.y = 360
		for _, kv := range d.Cover {
			pb.text(pb.bold, 10, pdfMargin, pb.y, th.Accent, kv[0])
			pb.text(pb.reg, 10, pdfMargin+110, pb.y, th.CoverText, kv[1])
			pb.y -= 18
		}
	case len(d.Cover) > 0:
		if th.Cover == "band" {
			pb.y = pdfPageH - 360
		}
		pb.table(docBlock{Kind: bkTable, Widths: []int{1, 3}, Rows: d.coverRows()})
	}
	pb.newPage()
}

func (pb *pdfBuilder) heading(level int, text string) {
	size, before, after := [4]float64{0, 18, 14, 11.5}[level], [4]float64{0, 20, 14, 10}[level], 6.0
	colour := [4]string{"", pb.d.Theme.Primary, pb.d.Theme.Secondary, "404040"}[level]
	indent := 0.0
	if level == 1 && pb.d.Theme.H1 == "bar" {
		indent = 11
	}
	lines := pb.bold.wrap(text, size, pdfTextW)
	leading := size * 1.25
	pb.ensure(before + float64(len(lines))*leading + after + 48)
	if pb.y < pdfPageH-pdfMargin-1 {
		pb.y -= before
	}
	top := pb.y
	for _, l := range lines {
		pb.text(pb.bold, size, pdfMargin+indent, pb.y-size*0.85, colour, l)
		pb.y -= leading
	}
	switch {
	case level == 1 && pb.d.Theme.H1 == "bar":
		pb.rect(pdfMargin, pb.y+2, 4, top-pb.y-2, pb.d.Theme.Accent)
	case level == 1:
		fmt.Fprintf(pb.cur, "0.75 w %s RG %.2f %.2f m %.2f %.2f l S\n", rgb(pb.d.Theme.Primary), pdfMargin, pb.y+2, pdfPageW-pdfMargin, pb.y+2)
		pb.y -= 3
	}
	pb.y -= after
}

func (pb *pdfBuilder) paragraph(text string) {
	for _, l := range pb.reg.wrap(text, 10, pdfTextW) {
		pb.ensure(14)
		pb.text(pb.reg, 10, pdfMargin, pb.y-8.5, "000000", l)
		pb.y -= 14
	}
	pb.y -= 5
}

func (pb *pdfBuilder) bullets(blk docBlock) {
	for n, it := range blk.Items {
		for i, l := range pb.reg.wrap(it, 10, pdfTextW-16) {
			pb.ensure(14)
			if i == 0 {
				pb.text(pb.reg, 10, pdfMargin+4, pb.y-8.5, "000000", listLabel(blk, n))
			}
			pb.text(pb.reg, 10, pdfMargin+16, pb.y-8.5, "000000", l)
			pb.y -= 14
		}
		pb.y -= 2
	}
	pb.y -= 4
}

func (pb *pdfBuilder) code(text string) {
	for _, l := range pb.mono.wrap(text, 8.5, pdfTextW-10) {
		pb.ensure(11.5)
		pb.rect(pdfMargin, pb.y-11.5, pdfTextW, 11.5, "F2F2F2")
		pb.text(pb.mono, 8.5, pdfMargin+5, pb.y-8.5, "000000", l)
		pb.y -= 11.5
	}
	pb.y -= 8
}

type pdfCellLines struct {
	lines  []string
	cell   docCell
	font   *pdfFont
	colour string
}

func (pb *pdfBuilder) table(blk docBlock) {
	n := len(blk.Head)
	if n == 0 && len(blk.Rows) > 0 {
		n = len(blk.Rows[0])
	}
	widths := scaleWidths(blk.Widths, n, 10000)
	colW := make([]float64, n)
	for i, w := range widths {
		colW[i] = pdfTextW * float64(w) / 10000
	}
	const size, leading, pad = 9.0, 12.0, 4.0
	prepare := func(cells []docCell) []pdfCellLines {
		out := make([]pdfCellLines, n)
		for i := 0; i < n; i++ {
			c := docCell{}
			if i < len(cells) {
				c = cells[i]
			}
			f := pb.reg
			if c.Bold {
				f = pb.bold
			}
			colour := "000000"
			if c.Fill != "" {
				colour = textOnFill(c.Fill)
			}
			out[i] = pdfCellLines{lines: f.wrap(c.Text, size, colW[i]-2*pad), cell: c, font: f, colour: colour}
		}
		return out
	}
	draw := func(cells []pdfCellLines, from, count int) int {
		x := pdfMargin
		h := float64(count)*leading + 2*pad
		for i, c := range cells {
			if c.cell.Fill != "" {
				pb.rect(x, pb.y-h, colW[i], h, c.cell.Fill)
			}
			pb.box(x, pb.y-h, colW[i], h, "BFBFBF")
			for k := 0; k < count && from+k < len(c.lines); k++ {
				pb.text(c.font, size, x+pad, pb.y-pad-size*0.85-float64(k)*leading, c.colour, c.lines[from+k])
			}
			x += colW[i]
		}
		pb.y -= h
		return count
	}
	row := func(cells []pdfCellLines, repeat []pdfCellLines) {
		total := 0
		for _, c := range cells {
			total = max(total, len(c.lines))
		}
		for from := 0; from < total || from == 0; {
			room := int((pb.y - pdfBottom - 2*pad) / leading)
			if room < min(total-from, 2) {
				pb.newPage()
				if repeat != nil {
					draw(repeat, 0, rowLines(repeat))
				}
				room = int((pb.y - pdfBottom - 2*pad) / leading)
			}
			count := min(total-from, room)
			if count < 1 {
				count = 1
			}
			from += draw(cells, from, count)
			if total == 0 {
				break
			}
		}
	}
	var head []pdfCellLines
	headCells, bodyRows := pb.d.tableRows(blk)
	if len(headCells) > 0 {
		head = prepare(headCells)
		if pb.y-(rowHeight(head)+rowHeight(prepare(bodyRows[0]))) < pdfBottom {
			pb.newPage()
		}
		draw(head, 0, rowLines(head))
	}
	for _, r := range bodyRows {
		row(prepare(r), head)
	}
}

func rowLines(cells []pdfCellLines) int {
	n := 1
	for _, c := range cells {
		n = max(n, len(c.lines))
	}
	return n
}

func rowHeight(cells []pdfCellLines) float64 { return float64(rowLines(cells))*12 + 8 }

func (pb *pdfBuilder) footers(classification string) {
	total := len(pb.pages)
	for i, pg := range pb.pages {
		if i == 0 {
			continue
		}
		pb.cur = pg
		fmt.Fprintf(pg, "0.5 w %s RG %.2f 44 m %.2f 44 l S\n", rgb("BFBFBF"), pdfMargin, pdfPageW-pdfMargin)
		pb.text(pb.reg, 8, pdfMargin, 32, "595959", classification)
		pb.text(pb.reg, 8, pdfMargin, pdfPageH-34, "595959", pb.d.Title)
		right := pb.d.HeaderRight
		pb.text(pb.reg, 8, pdfPageW-pdfMargin-pb.reg.width(right, 8), pdfPageH-34, "595959", right)
		pb.rect(pdfMargin, pdfPageH-40, pdfTextW, 1, pb.d.Theme.Accent)
		label := fmt.Sprintf("Page %d of %d", i+1, total)
		pb.text(pb.reg, 8, pdfPageW-pdfMargin-pb.reg.width(label, 8), 32, "595959", label)
	}
}

type pdfOut struct {
	buf  bytes.Buffer
	offs map[int]int
}

func (o *pdfOut) obj(id int, body string) {
	o.offs[id] = o.buf.Len()
	fmt.Fprintf(&o.buf, "%d 0 obj\n%s\nendobj\n", id, body)
}

func (o *pdfOut) stream(id int, dict string, data []byte) error {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write(data); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	o.offs[id] = o.buf.Len()
	fmt.Fprintf(&o.buf, "%d 0 obj\n<< %s /Filter /FlateDecode /Length %d >>\nstream\n", id, dict, z.Len())
	o.buf.Write(z.Bytes())
	o.buf.WriteString("\nendstream\nendobj\n")
	return nil
}

func pdfString(s string) string {
	u := utf16.Encode([]rune(s))
	var b strings.Builder
	b.WriteString("<FEFF")
	for _, c := range u {
		fmt.Fprintf(&b, "%04X", c)
	}
	return b.String() + ">"
}

func (pb *pdfBuilder) assemble(d *reportDoc) ([]byte, error) {
	o := &pdfOut{offs: map[int]int{}}
	o.buf.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	fonts := []*pdfFont{pb.reg, pb.bold, pb.mono}
	fontBase := 4
	pageBase := fontBase + 5*len(fonts)
	var fontRes, kids []string
	for i, f := range fonts {
		id := fontBase + 5*i
		fontRes = append(fontRes, fmt.Sprintf("/%s %d 0 R", f.res, id))
		gids := make([]int, 0, len(f.used))
		for g := range f.used {
			gids = append(gids, int(g))
		}
		sort.Ints(gids)
		var w, cmap strings.Builder
		w.WriteString("[")
		for _, g := range gids {
			fmt.Fprintf(&w, " %d [%.0f]", g, f.advance(sfnt.GlyphIndex(g)))
		}
		w.WriteString(" ]")
		for from := 0; from < len(gids); from += 100 {
			chunk := gids[from:min(from+100, len(gids))]
			fmt.Fprintf(&cmap, "%d beginbfchar\n", len(chunk))
			for _, g := range chunk {
				r := f.used[sfnt.GlyphIndex(g)]
				if r > 0xffff {
					r = '?'
				}
				fmt.Fprintf(&cmap, "<%04X> <%04X>\n", g, r)
			}
			cmap.WriteString("endbfchar\n")
		}
		flags := 32
		if f.mono {
			flags = 33
		}
		o.obj(id, fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%d 0 R] /ToUnicode %d 0 R >>", f.name, id+1, id+4))
		o.obj(id+1, fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /DW 500 /W %s /CIDToGIDMap /Identity >>", f.name, id+2, w.String()))
		o.obj(id+2, fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [-200 -300 1200 1000] /ItalicAngle 0 /Ascent %.0f /Descent %.0f /CapHeight 700 /StemV 80 /FontFile2 %d 0 R >>", f.name, flags, f.ascent, -f.descent, id+3))
		if err := o.stream(id+3, fmt.Sprintf("/Length1 %d", len(f.ttf)), f.ttf); err != nil {
			return nil, err
		}
		cm := "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n" +
			cmap.String() + "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"
		if err := o.stream(id+4, "", []byte(cm)); err != nil {
			return nil, err
		}
	}
	imgID := pageBase + 2*len(pb.pages)
	xobj := ""
	if d.Logo != nil {
		xobj = fmt.Sprintf(" /XObject << /Im1 %d 0 R >>", imgID)
	}
	for i, pg := range pb.pages {
		pid, cid := pageBase+2*i, pageBase+2*i+1
		kids = append(kids, fmt.Sprintf("%d 0 R", pid))
		o.obj(pid, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << %s >>%s >> /Contents %d 0 R >>", pdfPageW, pdfPageH, strings.Join(fontRes, " "), xobj, cid))
		if err := o.stream(cid, "", pg.Bytes()); err != nil {
			return nil, err
		}
	}
	o.obj(1, "<< /Type /Catalog /Pages 2 0 R /PageMode /UseOutlines >>")
	o.obj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids)))
	o.obj(3, fmt.Sprintf("<< /Title %s /Producer (sift-code) /CreationDate (D:%sZ) >>", pdfString(d.Title), d.Created.UTC().Format("20060102150405")))
	last := pageBase + 2*len(pb.pages) - 1
	if d.Logo != nil {
		pix, err := d.Logo.rgb()
		if err != nil {
			return nil, err
		}
		if err := o.stream(imgID, fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8", d.Logo.W, d.Logo.H), pix); err != nil {
			return nil, err
		}
		last = imgID
	}
	xref := o.buf.Len()
	fmt.Fprintf(&o.buf, "xref\n0 %d\n0000000000 65535 f \n", last+1)
	for id := 1; id <= last; id++ {
		fmt.Fprintf(&o.buf, "%010d 00000 n \n", o.offs[id])
	}
	fmt.Fprintf(&o.buf, "trailer\n<< /Size %d /Root 1 0 R /Info 3 0 R >>\nstartxref\n%d\n%%%%EOF\n", last+1, xref)
	return o.buf.Bytes(), nil
}

func pdfRegularTTF() []byte { return goregular.TTF }
