package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestSecretScanMasksRawValuesAndFindsPatterns(t *testing.T) {
	dir := testenv.TempDir(t)
	sample := filepath.Join(dir, "app.env")
	rawKey := "ghp_1234567890abcdefghijklmnopqrstuv"
	rawHigh := "X9kL2mP8qR4tV7wZ1yB5nC3fH6jD0sA2"
	anthropicKey := "sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345"
	hfToken := "hf_abcdefghijklmnopqrstuvwxyz0123456789"
	content := "GITHUB_TOKEN=" + rawKey + "\nANTHROPIC_KEY=" + anthropicKey + "\nHF_TOKEN=" + hfToken + "\nAPI_SECRET=" + rawHigh + "\nNORMAL=hello_world\n"
	if err := os.WriteFile(sample, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := newSecretScanTool(dir)
	out, err := tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{rawKey, rawHigh, anthropicKey, hfToken} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret_scan leaked raw secret %q:\n%s", secret, out)
		}
	}
	for _, rule := range []string{"github_token", "anthropic_api_key", "huggingface_token", "high_entropy_credential"} {
		if !strings.Contains(out, rule) {
			t.Fatalf("expected %s finding:\n%s", rule, out)
		}
	}
}

func TestLogTriageSummarizesSeveritiesAndTopIPs(t *testing.T) {
	dir := testenv.TempDir(t)
	logFile := filepath.Join(dir, "auth.log")
	content := strings.Join([]string{
		"Dec 12 01:00:01 host sshd[1]: Failed password for invalid user admin from 203.0.113.10 port 50001",
		"Dec 12 01:00:02 host sshd[2]: Failed password for invalid user root from 203.0.113.10 port 50002",
		"Dec 12 01:00:03 host nginx: 198.51.100.5 \"GET /admin HTTP/1.1\" 403 128",
		"Dec 12 01:00:04 host app: ERROR database connection timeout",
		"Dec 12 01:00:05 host app: INFO healthcheck ok",
	}, "\n")
	if err := os.WriteFile(logFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := newLogTriageTool(dir)
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"auth.log"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"errors/fatal=1", "auth_failures=2", "203.0.113.10 (2)", "403 (1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("log_triage output missing %q:\n%s", want, out)
		}
	}
}

func TestConfigAuditFindsWorkflowAndMCPIssues(t *testing.T) {
	dir := testenv.TempDir(t)
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wf := "on: pull_request_target\npermissions: write-all\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}
	mcp := `{"servers":{"remote":{"url":"http://mcp.corp.example/sse"},"local":{"url":"http://127.0.0.1:8080"}}}`
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(mcp), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := newConfigAuditTool(dir)
	out, err := tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gha_unpinned_action", "gha_write_all", "gha_pull_request_target", "insecure_http_endpoint"} {
		if !strings.Contains(out, want) {
			t.Errorf("config_audit missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "127.0.0.1") {
		t.Errorf("config_audit should not flag loopback HTTP:\n%s", out)
	}
}

func TestCLIBridgeListAndAllowlistEnforcement(t *testing.T) {
	dir := testenv.TempDir(t)
	tool := newCLIBridgeTool(scannerHost{root: dir})

	out, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"list"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "pcap-triage") || !strings.Contains(out, "logsentinel") {
		t.Fatalf("unexpected list output:\n%s", out)
	}

	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"run","tool":"rm","args":["-rf","/"]}`)); err == nil {
		t.Fatal("expected non-allowlisted tool to be rejected")
	}
}
