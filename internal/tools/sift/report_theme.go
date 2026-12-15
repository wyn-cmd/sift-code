package sift

import (
	"fmt"
	"strings"
)

// reportTheme is the visual design of a report. The same content renders under
// any theme; a theme changes colour, type, cover & table styling only.
type reportTheme struct {
	Name        string
	Description string
	Primary     string // cover & H1
	Secondary   string // H2
	Accent      string // rules, bars & the running header
	HeadFill    string // table header row
	Zebra       string // alternate table rows
	KeyFill     string // key column of a key-value table
	CoverText   string // text on a filled cover
	CoverMuted  string
	Cover       string // "rule", "band" or "block"
	H1          string // "rule" or "bar"
	BodyFont    string
	HeadFont    string
	Severity    map[string]string
}

var defaultSeverity = map[string]string{"critical": "C00000", "high": "E8590C", "medium": "F2C200", "low": "5B9BD5", "info": "A6A6A6"}

var reportThemes = []reportTheme{
	{Name: "classic", Description: "Navy headings with a rule under each chapter title; a quiet, formal cover.",
		Primary: "1F3864", Secondary: "2F5496", Accent: "1F3864", HeadFill: "1F3864", Zebra: "F3F6FB", KeyFill: "E9EEF7",
		CoverText: "FFFFFF", CoverMuted: "D9E2F3", Cover: "rule", H1: "rule", BodyFont: "Calibri", HeadFont: "Calibri", Severity: defaultSeverity},
	{Name: "modern", Description: "Teal & amber with a colour band across the cover and a bar beside each chapter title.",
		Primary: "0F766E", Secondary: "115E59", Accent: "F59E0B", HeadFill: "0F766E", Zebra: "F0FAF8", KeyFill: "DDF1EE",
		CoverText: "FFFFFF", CoverMuted: "CCEBE6", Cover: "band", H1: "bar", BodyFont: "Arial", HeadFont: "Arial", Severity: defaultSeverity},
	{Name: "midnight", Description: "A dark cover panel with a sky-blue accent, serif chapter titles, & a bar beside each.",
		Primary: "0B1F3A", Secondary: "1E3A5F", Accent: "38BDF8", HeadFill: "1E293B", Zebra: "F1F5F9", KeyFill: "E2E8F0",
		CoverText: "FFFFFF", CoverMuted: "A8B8CC", Cover: "block", H1: "bar", BodyFont: "Calibri", HeadFont: "Georgia", Severity: defaultSeverity},
	{Name: "mono", Description: "Greyscale only, so it prints well in black & white; severity reads by shade & label.",
		Primary: "262626", Secondary: "404040", Accent: "7F7F7F", HeadFill: "404040", Zebra: "F2F2F2", KeyFill: "E6E6E6",
		CoverText: "FFFFFF", CoverMuted: "D9D9D9", Cover: "rule", H1: "rule", BodyFont: "Arial", HeadFont: "Times New Roman",
		Severity: map[string]string{"critical": "000000", "high": "404040", "medium": "808080", "low": "BFBFBF", "info": "E0E0E0"}},
}

const defaultReportTheme = "classic"

func reportThemeNames() []string {
	out := make([]string, len(reportThemes))
	for i, t := range reportThemes {
		out[i] = t.Name
	}
	return out
}

// ReportTemplateInfo returns each template's name & one-line description.
func ReportTemplateInfo() [][2]string {
	out := make([][2]string, len(reportThemes))
	for i, t := range reportThemes {
		out[i] = [2]string{t.Name, t.Description}
	}
	return out
}

// CheckReportTemplate reports whether name is a template (empty means the default).
func CheckReportTemplate(name string) error {
	_, err := themeByName(name)
	return err
}

func themeByName(name string) (*reportTheme, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = defaultReportTheme
	}
	for i := range reportThemes {
		if reportThemes[i].Name == name {
			return &reportThemes[i], nil
		}
	}
	return nil, fmt.Errorf("template %q must be one of %s", name, strings.Join(reportThemeNames(), ", "))
}

func (t *reportTheme) severityCell(sev string) docCell {
	return docCell{Text: strings.ToUpper(sev), Fill: t.Severity[sev], Bold: true}
}

// zebra returns the fill for body row i of a table with a header, or "".
func (t *reportTheme) zebra(i int) string {
	if i%2 == 1 {
		return t.Zebra
	}
	return ""
}

// expand fills {{NAME}} placeholders in a style sheet with the theme's values.
func (t *reportTheme) expand(s string) string {
	border, ind := `<w:pBdr><w:bottom w:val="single" w:sz="8" w:space="3" w:color="`+t.Primary+`"/></w:pBdr>`, ""
	if t.H1 == "bar" {
		border, ind = `<w:pBdr><w:left w:val="single" w:sz="36" w:space="8" w:color="`+t.Accent+`"/></w:pBdr>`, `<w:ind w:left="200"/>`
	}
	return strings.NewReplacer("{{H1BORDER}}", border, "{{H1IND}}", ind, "{{PRIMARY}}", t.Primary, "{{SECONDARY}}", t.Secondary, "{{ACCENT}}", t.Accent, "{{HEADFILL}}", t.HeadFill,
		"{{BODYFONT}}", t.BodyFont, "{{HEADFONT}}", t.HeadFont, "{{KEYFILL}}", t.KeyFill).Replace(s)
}
