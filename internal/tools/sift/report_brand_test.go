package sift

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func writeLogo(t *testing.T, name, format string, w, h int) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: 200, G: 30, B: 30, A: uint8(255 * (x + 1) / w)})
		}
	}
	var buf bytes.Buffer
	var err error
	if format == "jpeg" {
		err = jpeg.Encode(&buf, img, nil)
	} else {
		err = png.Encode(&buf, img)
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace(t), name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func brandedRun(t *testing.T, eng func(*EngagementSettings), format string) (root, out string, rt *pentestReportTool) {
	t.Helper()
	root, rt = sampleEngagement(t)
	e := rt.eng.get()
	eng(&e)
	rt.eng = EngagementEndpoint{Settings: func() EngagementSettings { return e }}
	args := strings.Replace(sampleArgs(""), `{"title":"Web Application`, `{"formats":["`+format+`"],"title":"Web Application`, 1)
	out, err := rt.Execute(context.Background(), json.RawMessage(args))
	if err != nil {
		t.Fatal(err)
	}
	return root, out, rt
}

func TestBrandSettingsAreValidated(t *testing.T) {
	logo := writeLogo(t, "logo.png", "png", 64, 32)
	for _, ok := range [][2]string{{"report_colour", "0F766E"}, {"report_colour", "#0f766e"}, {"report_font", "Noto Sans"}, {"report_sections", "findings, summary"}, {"report_logo", logo}, {"report_logo", ""}, {"report_colour", ""}} {
		if err := CheckReportBrand(ok[0], ok[1]); err != nil {
			t.Errorf("%s=%q: %v", ok[0], ok[1], err)
		}
	}
	for _, bad := range [][2]string{{"report_colour", "teal"}, {"report_colour", "12345"}, {"report_font", "Bad;Font"}, {"report_font", strings.Repeat("a", 41)},
		{"report_sections", "summary, nonsense"}, {"report_sections", "summary summary"}, {"report_logo", "relative.png"}, {"report_logo", filepath.Join(filepath.Dir(logo), "missing.png")}, {"nope", "x"}} {
		if err := CheckReportBrand(bad[0], bad[1]); err == nil {
			t.Errorf("%s=%q must be refused", bad[0], bad[1])
		}
	}
	tiny := writeLogo(t, "tiny.png", "png", 8, 8)
	if err := CheckReportBrand("report_logo", tiny); err == nil || !strings.Contains(err.Error(), "pixels") {
		t.Errorf("a tiny logo: %v", err)
	}
	notImg := filepath.Join(filepath.Dir(logo), "x.png")
	if err := os.WriteFile(notImg, []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckReportBrand("report_logo", notImg); err == nil || !strings.Contains(err.Error(), "PNG or JPEG") {
		t.Errorf("a non-image: %v", err)
	}
	big := filepath.Join(filepath.Dir(logo), "big.png")
	if err := os.WriteFile(big, append([]byte("\x89PNG"), make([]byte, logoMaxBytes+1)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckReportBrand("report_logo", big); err == nil {
		t.Error("an oversize logo must be refused")
	}
}

func TestBrandedReportCarriesTheLogoInEveryFormat(t *testing.T) {
	for _, tc := range []struct{ file, format string }{{"logo.png", "png"}, {"logo.jpg", "jpeg"}} {
		for _, theme := range []string{"classic", "modern", "midnight"} {
			logo := writeLogo(t, tc.file, tc.format, 120, 60)
			root, out, _ := brandedRun(t, func(e *EngagementSettings) { e.ReportLogo, e.ReportTemplate = logo, theme }, "pdf")
			pdf := reportFile(t, root, out, "pdf")
			if !bytes.Contains(pdf, []byte("/Subtype /Image")) || !bytes.Contains(pdf, []byte("/XObject")) {
				t.Fatalf("%s/%s: the PDF holds no image", tc.format, theme)
			}
			if _, err := exec.LookPath("pdfinfo"); err == nil {
				p := filepath.Join(root, "check.pdf")
				if err := os.WriteFile(p, pdf, 0o600); err != nil {
					t.Fatal(err)
				}
				if o, err := exec.Command("pdfinfo", p).CombinedOutput(); err != nil || !strings.Contains(string(o), "Pages:") {
					t.Fatalf("%s/%s: pdfinfo rejected the PDF: %v %s", tc.format, theme, err, o)
				}
				if o, err := exec.Command("pdfimages", "-list", p).CombinedOutput(); err == nil && !regexp.MustCompile("\\s120\\s+60\\s+rgb").Match(o) {
					t.Errorf("%s/%s: pdfimages does not list a 120x60 RGB image:\n%s", tc.format, theme, o)
				}
			}
			root, out, _ = brandedRun(t, func(e *EngagementSettings) { e.ReportLogo, e.ReportTemplate = logo, theme }, "docx")
			_, files, _ := zipFiles(t, reportFile(t, root, out, "docx"))
			ext := map[string]string{"png": "png", "jpeg": "jpg"}[tc.format]
			if len(files["word/media/logo."+ext]) == 0 || !strings.Contains(string(files["word/_rels/document.xml.rels"]), "media/logo."+ext) ||
				!strings.Contains(string(files["[Content_Types].xml"]), "image/"+tc.format) || !strings.Contains(string(files["word/document.xml"]), "r:embed=\"rId6\"") {
				t.Fatalf("%s/%s: the DOCX is missing a part of the picture", tc.format, theme)
			}
			for name, raw := range files {
				if strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".rels") {
					xmlWellFormed(t, name, raw)
				}
			}
			root, out, _ = brandedRun(t, func(e *EngagementSettings) { e.ReportLogo, e.ReportTemplate = logo, theme }, "odt")
			_, files, _ = zipFiles(t, reportFile(t, root, out, "odt"))
			if len(files["Pictures/logo."+ext]) == 0 || !strings.Contains(string(files["META-INF/manifest.xml"]), "Pictures/logo."+ext) || !strings.Contains(string(files["content.xml"]), "Pictures/logo."+ext) {
				t.Fatalf("%s/%s: the ODT is missing a part of the picture", tc.format, theme)
			}
			for _, name := range []string{"content.xml", "styles.xml", "META-INF/manifest.xml"} {
				xmlWellFormed(t, name, files[name])
			}
		}
	}
}

func TestBrandColourAndFontReachEveryFormat(t *testing.T) {
	set := func(e *EngagementSettings) {
		e.ReportColour, e.ReportFont, e.ReportTemplate = "#0F766E", "Noto Sans", "modern"
	}
	root, out, _ := brandedRun(t, set, "docx")
	_, files, _ := zipFiles(t, reportFile(t, root, out, "docx"))
	all := string(files["word/document.xml"]) + string(files["word/styles.xml"])
	if !strings.Contains(all, "0F766E") || !strings.Contains(all, "Noto Sans") {
		t.Error("the DOCX lacks the brand colour or font")
	}
	root, out, _ = brandedRun(t, set, "odt")
	_, files, _ = zipFiles(t, reportFile(t, root, out, "odt"))
	if all := strings.ToLower(string(files["content.xml"]) + string(files["styles.xml"])); !strings.Contains(all, "0f766e") || !strings.Contains(all, "noto sans") {
		t.Error("the ODT lacks the brand colour or font")
	}
	root, out, _ = brandedRun(t, set, "pdf")
	if !strings.Contains(inflatePDF(t, reportFile(t, root, out, "pdf")), "0.059 0.463 0.431") {
		t.Error("the PDF does not use the brand colour")
	}
}

func TestBrandedThemeLeavesTheTemplateUntouchedAndPicksReadableText(t *testing.T) {
	base := themeByNameMust(t, "modern")
	before := *base
	th, logo, notes := brandedTheme(base, EngagementSettings{ReportColour: "FFE08A"})
	if logo != nil || len(notes) != 0 || th.Primary != "FFE08A" || th.CoverText != "1F1F1F" {
		t.Errorf("a pale colour needs dark cover text: %+v %v %v", th, logo, notes)
	}
	if dark, _, _ := brandedTheme(base, EngagementSettings{ReportColour: "10203A"}); dark.CoverText != "FFFFFF" {
		t.Error("a dark colour needs white cover text")
	}
	if base.Primary != before.Primary || base.Zebra != before.Zebra {
		t.Error("applying a brand must not change the shared template")
	}
}

func TestUnusableBrandSettingsAreReportedNotIgnored(t *testing.T) {
	root, out, _ := brandedRun(t, func(e *EngagementSettings) {
		e.ReportColour, e.ReportFont, e.ReportLogo, e.ReportSections = "teal", "Bad;Font", "/no/such/logo.png", "summary,bogus"
	}, "markdown")
	for _, want := range []string{"the brand colour was not applied", "the brand font was not applied", "the logo was not added", "the section order was not applied"} {
		if !strings.Contains(out, want) {
			t.Errorf("the result does not say %q:\n%s", want, out)
		}
	}
	if md := string(reportFile(t, root, out, "md")); !strings.Contains(md, "1. Executive summary") {
		t.Error("a bad order must fall back to the default order")
	}
}

func TestReportSectionOrderRenumbersChapters(t *testing.T) {
	root, out, _ := brandedRun(t, func(e *EngagementSettings) { e.ReportSections = "findings,summary" }, "markdown")
	md := string(reportFile(t, root, out, "md"))
	order := []string{"## 1. Summary of findings", "## 2. Detailed findings", "## 3. Executive summary", "## 4. Scope and authorisation", "## 5. Methodology"}
	last := -1
	for _, h := range order {
		i := strings.Index(md, h)
		if i < 0 || i < last {
			t.Fatalf("heading %q is missing or out of order in:\n%s", h, strings.Join(regexp.MustCompile("(?m)^## .*").FindAllString(md, -1), "\n"))
		}
		last = i
	}
	if strings.Index(md, "## Appendix A") < strings.Index(md, "Limitations and areas not tested") {
		t.Error("the appendices must stay last")
	}
	if !strings.Contains(md, "Contents") || strings.Index(md, "## Document control") > strings.Index(md, "## 1. Summary") {
		t.Error("document control must stay first")
	}
}

func TestDefaultReportKeepsItsFixedNumbering(t *testing.T) {
	root, out, _ := brandedRun(t, func(e *EngagementSettings) {}, "markdown")
	md := string(reportFile(t, root, out, "md"))
	for _, h := range []string{"## 1. Executive summary", "## 2. Scope and authorisation", "## 3. Methodology", "## 4. Summary of findings", "## 5. Detailed findings", "## 6. Positive observations", "## 7. Recommendations", "## 8. Limitations and areas not tested"} {
		if !strings.Contains(md, h) {
			t.Errorf("the default report lacks %q", h)
		}
	}
}

// inflatePDF returns every stream of a PDF, decompressed, so a test can look at what is drawn.
func inflatePDF(t *testing.T, pdf []byte) string {
	t.Helper()
	var out strings.Builder
	rest := pdf
	for {
		i := bytes.Index(rest, []byte(">>\nstream\n"))
		if i < 0 {
			return out.String()
		}
		rest = rest[i+len(">>\nstream\n"):]
		j := bytes.Index(rest, []byte("\nendstream"))
		if j < 0 {
			return out.String()
		}
		if zr, err := zlib.NewReader(bytes.NewReader(rest[:j])); err == nil {
			if b, err := io.ReadAll(zr); err == nil && len(b) < 1<<20 {
				out.Write(b)
			}
		}
		rest = rest[j:]
	}
}

func TestBrandedCoverTextStaysReadableOnTheBrandColour(t *testing.T) {
	for _, theme := range []string{"modern", "midnight"} {
		for _, colour := range []string{"0F766E", "10203A", "FFE08A", "C00000", "FFFFFF", "000000", "808080"} {
			th, _, _ := brandedTheme(themeByNameMust(t, theme), EngagementSettings{ReportColour: colour})
			for name, text := range map[string]string{"accent": th.Accent, "title": th.CoverText, "muted": th.CoverMuted} {
				if d := luminance(text) - luminance(th.Primary); d < 0.2 && d > -0.2 {
					t.Errorf("%s cover %s on %s: %s %s is too close to the background (difference %.2f)", theme, name, colour, name, text, d)
				}
			}
		}
	}
}
