package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"reasonix/internal/contract/config"
)

// The line a Windows user writes by hand, and the file it leaves unreadable.
const brokenUserConfigBody = "default_model = \"existing/model-a\"\n\n" +
	"[[providers]]\nname = \"existing\"\nkind = \"openai\"\nbase_url = \"https://example.invalid/v1\"\n" +
	"models = [\"model-a\"]\ndefault = \"model-a\"\napi_key_env = \"EXISTING_API_KEY\"\n\n" +
	"[[plugins]]\nname = \"local\"\n" + `command = "C:\Scripts\mcp.exe"` + "\n"

// The line the parser stops at in the file above.
const brokenLine = 13

func breakUserConfig(t *testing.T) string {
	t.Helper()
	path := config.UserConfigPath()
	if err := os.WriteFile(path, []byte(brokenUserConfigBody), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every settings panel writes to one file, so a file that will not parse is one
// condition with one code — not each panel's own sentence about columns. The
// sandbox panel is where this was reported; permissions answers the same.
func TestASaveIntoAnUnreadableConfigRefusesWithOneCode(t *testing.T) {
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	breakUserConfig(t)
	srv := httptest.NewServer(operatorHandler(s))
	defer srv.Close()

	for _, path := range []string{"/sandbox", "/permissions"} {
		resp := postProvider(t, srv.URL, path, `{"mode":"ask","deny":[],"ask":[],"allow":[],"bash":"off"}`)
		var body Reason
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || body.Code != "config.unparsed" {
			t.Fatalf("POST %s = %d %q, want 409 config.unparsed", path, resp.StatusCode, body.Code)
		}
		if body.Params["line"] != float64(brokenLine) {
			t.Fatalf("params = %v, want the offending line in them", body.Params)
		}
		if repair, _ := body.Params["repair"].(string); repair == "" {
			t.Fatalf("params = %v, want the repair to offer", body.Params)
		}
	}
}
