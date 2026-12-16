package sift

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
)

func themedArgs(template, format string) string {
	args := sampleArgs("")
	head := `{"formats":["` + format + `"],`
	if template != "" {
		head += `"template":"` + template + `",`
	}
	return strings.Replace(args, "{", head, 1)
}

func zipEntry(t *testing.T, raw []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			return string(b)
		}
	}
	t.Fatalf("no %s in package", name)
	return ""
}

func TestReportTemplatesRenderInEveryFormat(t *testing.T) {
	for _, th := range reportThemes {
		for _, format := range []string{"docx", "odt", "pdf", "markdown"} {
			root, rt := sampleEngagement(t)
			out, err := rt.Execute(context.Background(), json.RawMessage(themedArgs(th.Name, format)))
			if err != nil {
				t.Fatalf("%s/%s: %v", th.Name, format, err)
			}
			ext := map[string]string{"markdown": "md"}[format]
			if ext == "" {
				ext = format
			}
			raw := reportFile(t, root, out, ext)
			switch format {
			case "docx":
				for _, part := range []string{"word/document.xml", "word/styles.xml", "word/header1.xml", "word/header2.xml", "word/footer2.xml"} {
					xmlWellFormed(t, th.Name+"/"+part, []byte(zipEntry(t, raw, part)))
				}
				if !strings.Contains(zipEntry(t, raw, "word/styles.xml"), th.Primary) {
					t.Errorf("%s: DOCX styles do not carry the theme colour %s", th.Name, th.Primary)
				}
				if strings.Contains(zipEntry(t, raw, "word/styles.xml"), "{{") {
					t.Errorf("%s: DOCX styles keep an unexpanded placeholder", th.Name)
				}
			case "odt":
				for _, part := range []string{"content.xml", "styles.xml", "meta.xml"} {
					xmlWellFormed(t, th.Name+"/"+part, []byte(zipEntry(t, raw, part)))
				}
				if strings.Contains(zipEntry(t, raw, "styles.xml"), "{{") {
					t.Errorf("%s: ODT styles keep an unexpanded placeholder", th.Name)
				}
			case "pdf":
				if _, err := exec.LookPath("pdftotext"); err == nil && !strings.Contains(pdfText(t, raw), "Executive summary") {
					t.Errorf("%s: PDF lost its text", th.Name)
				}
			}
		}
	}
}

func TestReportTemplateChoice(t *testing.T) {
	root, rt := sampleEngagement(t)
	out, err := rt.Execute(context.Background(), json.RawMessage(themedArgs("midnight", "docx")))
	if err != nil {
		t.Fatal(err)
	}
	midnight := themeByNameMust(t, "midnight")
	if !strings.Contains(zipEntry(t, reportFile(t, root, out, "docx"), "word/styles.xml"), midnight.Primary) {
		t.Error("the template argument did not reach the DOCX")
	}

	root, rt = sampleEngagement(t)
	rt.eng = EngagementEndpoint{Settings: func() EngagementSettings { return EngagementSettings{Name: "n", ReportTemplate: "modern"} }}
	out, err = rt.Execute(context.Background(), json.RawMessage(themedArgs("", "docx")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(zipEntry(t, reportFile(t, root, out, "docx"), "word/styles.xml"), themeByNameMust(t, "modern").Primary) {
		t.Error("the configured template was not used when the call named none")
	}

	root, rt = sampleEngagement(t)
	out, err = rt.Execute(context.Background(), json.RawMessage(themedArgs("", "docx")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(zipEntry(t, reportFile(t, root, out, "docx"), "word/styles.xml"), themeByNameMust(t, defaultReportTheme).Primary) {
		t.Error("the default template was not used")
	}
}

func TestReportTemplateUnknownRejected(t *testing.T) {
	_, rt := sampleEngagement(t)
	_, err := rt.Execute(context.Background(), json.RawMessage(themedArgs("neon", "docx")))
	if !errors.Is(err, ErrPentestReportRejected) {
		t.Fatalf("err = %v, want ErrPentestReportRejected", err)
	}
	if err := CheckReportTemplate("neon"); err == nil {
		t.Error("CheckReportTemplate accepted an unknown template")
	}
	if err := CheckReportTemplate(""); err != nil {
		t.Errorf("empty template should mean the default: %v", err)
	}
}

func TestReportTemplatesAreDistinct(t *testing.T) {
	seen := map[string]string{}
	for _, th := range reportThemes {
		key := th.Primary + th.Accent + th.Cover + th.H1
		if prev, ok := seen[key]; ok {
			t.Errorf("%s and %s look identical", th.Name, prev)
		}
		seen[key] = th.Name
		if th.Description == "" || len(th.Severity) < 5 {
			t.Errorf("%s: incomplete theme", th.Name)
		}
	}
}

func themeByNameMust(t *testing.T, name string) *reportTheme {
	t.Helper()
	th, err := themeByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return th
}
