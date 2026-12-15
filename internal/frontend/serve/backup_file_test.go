package serve

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/contract/config"
)

const fileTestConfig = `
default_model = "work/model-a"

[[providers]]
name = "work"
kind = "openai"
base_url = "https://api.example.com/v1"
api_key_env = "WORK_API_KEY"
models = ["model-a"]
`

func localBackupServer(t *testing.T) *httptest.Server {
	t.Helper()
	s := noProviderServer(t)
	if err := os.MkdirAll(filepath.Dir(config.UserConfigPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.UserConfigPath(), []byte(fileTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WORK_API_KEY", "sk-never-in-the-file-in-plain")
	srv := httptest.NewServer(operatorHandler(s))
	t.Cleanup(srv.Close)
	return srv
}

func postFile(t *testing.T, url string, body any) (int, []byte) {
	t.Helper()
	raw, _ := json.Marshal(body)
	res, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(res.Body)
	return res.StatusCode, out.Bytes()
}

type exportedFile struct {
	Name string `json:"name"`
	File string `json:"file"`
}

func exportFile(t *testing.T, srv *httptest.Server, categories []string, pass string) (int, exportedFile, []byte) {
	t.Helper()
	status, raw := postFile(t, srv.URL+"/backups/file/export", map[string]any{"categories": categories, "passphrase": pass})
	var out exportedFile
	_ = json.Unmarshal(raw, &out)
	return status, out, raw
}
