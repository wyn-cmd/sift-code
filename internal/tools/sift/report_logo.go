package sift

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
)

const (
	logoBoxW = 150.0 // points
	logoBoxH = 54.0
)

// size fits the logo inside the cover's logo box without distorting it.
func (l *reportLogo) size() (w, h float64) {
	scale := min(logoBoxW/float64(l.W), logoBoxH/float64(l.H))
	return float64(l.W) * scale, float64(l.H) * scale
}

// rgb returns the pixels as 8-bit RGB, with transparency flattened onto white
// because the PDF writer carries no soft mask.
func (l *reportLogo) rgb() ([]byte, error) {
	img, _, err := image.Decode(bytes.NewReader(l.Data))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	flat := image.NewNRGBA(b)
	draw.Draw(flat, b, &image.Uniform{C: color.White}, image.Point{}, draw.Src)
	draw.Draw(flat, b, img, b.Min, draw.Over)
	out := make([]byte, 0, b.Dx()*b.Dy()*3)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := flat.NRGBAAt(x, y)
			out = append(out, c.R, c.G, c.B)
		}
	}
	return out, nil
}

// pdfLogo draws the logo with its top-left corner at (x, top).
func (pb *pdfBuilder) logo(x, top float64) {
	if pb.d.Logo == nil {
		return
	}
	w, h := pb.d.Logo.size()
	fmt.Fprintf(pb.cur, "q %.2f 0 0 %.2f %.2f %.2f cm /Im1 Do Q\n", w, h, x, top-h)
}

func docxEMU(pt float64) int { return int(pt*12700 + 0.5) }

// docxLogo is an inline picture in its own paragraph.
func (l *reportLogo) docx(spacingAfter int) string {
	w, h := l.size()
	cx, cy := docxEMU(w), docxEMU(h)
	return fmt.Sprintf(`<w:p><w:pPr><w:spacing w:before="0" w:after="%d"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%d" cy="%d"/><wp:docPr id="1" name="Logo" descr="Logo"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="0" name="logo.%s"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId6"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`, spacingAfter, cx, cy, l.ext(), cx, cy)
}

// odt is an as-character frame in its own paragraph.
func (l *reportLogo) odt() string {
	w, h := l.size()
	return fmt.Sprintf(`<text:p text:style-name="CoverTop"><draw:frame draw:name="Logo" text:anchor-type="as-char" svg:width="%.3fcm" svg:height="%.3fcm"><draw:image xlink:href="Pictures/logo.%s" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame></text:p>`, w*0.035278, h*0.035278, l.ext())
}
