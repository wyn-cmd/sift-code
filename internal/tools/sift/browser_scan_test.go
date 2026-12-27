package sift

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestBrowserScanRequiresScopeAuthorisationBeforeLaunching(t *testing.T) {
	root := testenv.TempDir(t)
	h := scannerHost{root: root, eng: EngagementEndpoint{Settings: func() EngagementSettings {
		return EngagementSettings{Reference: "T-1", AuthorisedBy: "Ada"}
	}}, limits: &targetLimits{}}
	tool := newBrowserScanTool(h, BrowserEndpoint{})
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"status"}`)); err != nil || !strings.Contains(tool.status(), "no browser session") {
		t.Fatalf("status = %q err=%v", tool.status(), err)
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"open","url":"ftp://example.com"}`)); !errors.Is(err, ErrBrowserScanRejected) {
		t.Fatalf("bad scheme error = %v", err)
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"open","url":"http://127.0.0.1:1/"}`)); !errors.Is(err, ErrBrowserScanApprovalRequired) {
		t.Fatalf("out-of-scope open error = %v, want ErrBrowserScanApprovalRequired", err)
	}
	if tool.session != nil {
		t.Fatal("a refused open left a browser session behind")
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"snapshot"}`)); !errors.Is(err, ErrBrowserScanRejected) {
		t.Fatalf("snapshot without open error = %v", err)
	}
	if out, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"close"}`)); err != nil || !strings.Contains(out, "no browser session") {
		t.Fatalf("close = %q err=%v", out, err)
	}
}
