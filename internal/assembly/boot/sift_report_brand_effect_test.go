package boot

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/contract/config"
)

// The user's brand settings reach pentest_report through the real assembly: the
// report written to disk carries the logo, the colour & the chosen chapter order.
func TestBrandSettingsReachAReportBuiltThroughSecActive(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewNRGBA(image.Rect(0, 0, 80, 40))); err != nil {
		t.Fatal(err)
	}
	logoPath := filepath.Join(home, "brand-logo.png")
	if err := os.WriteFile(logoPath, logo.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	user := fmt.Sprintf("[sift.engagement]\nreport_colour = \"0F766E\"\nreport_logo = %q\nreport_sections = \"findings,summary\"\n", logoPath)
	if err := os.WriteFile(config.RootsForHome(home).UserConfigPath(), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	args := `{"title":"Web test","formats":["markdown","docx"],"executive_summary":"One issue.","findings":[{"title":"Open redirect","cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N","description":"The next parameter is not checked.","affected":["app.example.com"]}]}`
	provider, bodies := callProvider(t, "pentest_report", args)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-active", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Write the report.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := bodies(); len(got) < 2 || bytes.Contains(got[1], []byte("not applied")) || bytes.Contains(got[1], []byte("not added")) {
		t.Fatalf("a valid brand was reported as unusable: %d requests", len(got))
	}
	md, _ := filepath.Glob(filepath.Join(root, ".sift", "reports", "pentest-report-*.md"))
	docx, _ := filepath.Glob(filepath.Join(root, ".sift", "reports", "pentest-report-*.docx"))
	if len(md) != 1 || len(docx) != 1 {
		t.Fatalf("%d markdown & %d docx files written", len(md), len(docx))
	}
	text, _ := os.ReadFile(md[0])
	if a, b := strings.Index(string(text), "## 1. Summary of findings"), strings.Index(string(text), "## 3. Executive summary"); a < 0 || b < 0 || a > b {
		t.Errorf("the chapter order did not reach the report:\n%s", text)
	}
	if raw, _ := os.ReadFile(docx[0]); !bytes.Contains(raw, []byte("word/media/logo.png")) {
		t.Error("the logo did not reach the DOCX")
	}
}
