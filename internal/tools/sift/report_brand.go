package sift

import (
	"bytes"
	"fmt"
	"image"
	_ "image/jpeg" // the logo decoders
	_ "image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	logoMaxBytes = 1 << 20
	logoMinPx    = 16
	logoMaxPx    = 2000
)

var (
	brandColour = regexp.MustCompile(`^#?([0-9A-Fa-f]{6})$`)
	brandFont   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
)

// reportSectionIDs are the chapters a user may reorder, in their default order. The document
// control page comes first & the appendices, with the integrity statement, always come last.
var reportSectionIDs = []string{"summary", "scope", "methodology", "findings", "closing"}

// reportLogo is a user-supplied cover image, already checked.
type reportLogo struct {
	Data   []byte
	Format string // "png" or "jpeg"
	W, H   int
}

func (l *reportLogo) ext() string {
	if l.Format == "jpeg" {
		return "jpg"
	}
	return l.Format
}

func (l *reportLogo) mime() string { return "image/" + l.Format }

// CheckReportBrand validates one brand setting the way the report would use it.
// An empty value clears the setting & is always accepted.
func CheckReportBrand(key, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	switch key {
	case "report_colour":
		_, err := normaliseBrandColour(value)
		return err
	case "report_font":
		if !brandFont.MatchString(value) {
			return fmt.Errorf("report_font %q: use a font family name of letters, digits, spaces, dots, hyphens & underscores (at most 40 characters)", value)
		}
		return nil
	case "report_sections":
		_, err := parseSectionOrder(value)
		return err
	case "report_logo":
		if !filepath.IsAbs(value) {
			return fmt.Errorf("report_logo %q: give an absolute path", value)
		}
		_, err := loadReportLogo(value)
		return err
	}
	return fmt.Errorf("%q is not a report brand setting", key)
}

func normaliseBrandColour(s string) (string, error) {
	m := brandColour.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", fmt.Errorf("report_colour %q: want six hex digits such as 0F766E", s)
	}
	return strings.ToUpper(m[1]), nil
}

// parseSectionOrder returns the chapters in the order the user listed them,
// followed by any they left out in their default order.
func parseSectionOrder(s string) ([]string, error) {
	var order []string
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' }) {
		if !slices.Contains(reportSectionIDs, f) {
			return nil, fmt.Errorf("report_sections: %q must be one of %s", f, strings.Join(reportSectionIDs, ", "))
		}
		if slices.Contains(order, f) {
			return nil, fmt.Errorf("report_sections: %q is listed twice", f)
		}
		order = append(order, f)
	}
	for _, id := range reportSectionIDs {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	return order, nil
}

// loadReportLogo reads a PNG or JPEG the user named & checks its size & shape.
func loadReportLogo(path string) (*reportLogo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("report_logo: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > logoMaxBytes {
		return nil, fmt.Errorf("report_logo %s: want a regular file of at most %d KB", path, logoMaxBytes>>10)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("report_logo: %w", err)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return nil, fmt.Errorf("report_logo %s: want a PNG or JPEG image", path)
	}
	if cfg.Width < logoMinPx || cfg.Height < logoMinPx || cfg.Width > logoMaxPx || cfg.Height > logoMaxPx {
		return nil, fmt.Errorf("report_logo %s: the image is %dx%d; each side must be %d to %d pixels", path, cfg.Width, cfg.Height, logoMinPx, logoMaxPx)
	}
	return &reportLogo{Data: data, Format: format, W: cfg.Width, H: cfg.Height}, nil
}

func hexRGB(h string) (r, g, b float64) {
	v, _ := strconv.ParseUint(h, 16, 32)
	return float64(v >> 16 & 0xff), float64(v >> 8 & 0xff), float64(v & 0xff)
}

// mixColour blends a toward b; t=0 is a & t=1 is b.
func mixColour(a, b string, t float64) string {
	ar, ag, ab := hexRGB(a)
	br, bg, bb := hexRGB(b)
	mix := func(x, y float64) int { return int(x + (y-x)*t + 0.5) }
	return fmt.Sprintf("%02X%02X%02X", mix(ar, br), mix(ag, bg), mix(ab, bb))
}

// contrastTint is a tint of c that stays readable on a cover filled with c.
func contrastTint(c string) string {
	if luminance(c) <= 0.6 {
		return mixColour(c, "FFFFFF", 0.7)
	}
	return mixColour(c, "000000", 0.65)
}

func luminance(h string) float64 {
	r, g, b := hexRGB(h)
	return (0.299*r + 0.587*g + 0.114*b) / 255
}

// brandedTheme lays the user's colour & font over a template & loads the logo.
// A setting that cannot be used is dropped & reported, never silently ignored,
// so a report is still produced but says why it is not branded.
func brandedTheme(base *reportTheme, eng EngagementSettings) (*reportTheme, *reportLogo, []string) {
	th := *base
	var notes []string
	if v := strings.TrimSpace(eng.ReportColour); v != "" {
		if c, err := normaliseBrandColour(v); err != nil {
			notes = append(notes, "the brand colour was not applied: "+err.Error())
		} else {
			th.Primary, th.Secondary, th.Accent, th.HeadFill = c, mixColour(c, "000000", 0.15), c, c
			if th.Cover != "rule" {
				th.Accent = contrastTint(c)
			}
			th.Zebra, th.KeyFill = mixColour(c, "FFFFFF", 0.94), mixColour(c, "FFFFFF", 0.88)
			th.CoverText = "FFFFFF"
			if luminance(c) > 0.6 {
				th.CoverText = "1F1F1F"
			}
			th.CoverMuted = mixColour(th.CoverText, c, 0.3)
		}
	}
	if v := strings.TrimSpace(eng.ReportFont); v != "" {
		if err := CheckReportBrand("report_font", v); err != nil {
			notes = append(notes, "the brand font was not applied: "+err.Error())
		} else {
			th.BodyFont, th.HeadFont = v, v
		}
	}
	var logo *reportLogo
	if v := strings.TrimSpace(eng.ReportLogo); v != "" {
		l, err := loadReportLogo(v)
		if err != nil {
			notes = append(notes, "the logo was not added: "+err.Error())
		} else {
			logo = l
		}
	}
	return &th, logo, notes
}
