package sift

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestFfufResolvesBuiltinWordlistsAndWorkspaceFiles(t *testing.T) {
	root := testenv.TempDir(t)
	tool := &ffufFuzzTool{h: scannerHost{root: root}}
	for _, name := range []string{"paths", "api", "params", "subdomains", ""} {
		path, cleanup, err := tool.resolveWordlist(name)
		if err != nil {
			t.Fatalf("resolveWordlist(%q): %v", name, err)
		}
		data, err := os.ReadFile(path)
		if err != nil || len(strings.TrimSpace(string(data))) == 0 {
			cleanup()
			t.Fatalf("builtin wordlist %q is empty or unreadable: %v", name, err)
		}
		cleanup()
	}
	if err := os.WriteFile(filepath.Join(root, "api"), []byte("custom-entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "params"), 0o755); err != nil {
		t.Fatal(err)
	}
	path, cleanup, err := tool.resolveWordlist("params")
	if err != nil {
		t.Fatalf("directory named like a preset shadowed the builtin: %v", err)
	}
	data, _ := os.ReadFile(path)
	cleanup()
	if strings.TrimSpace(string(data)) == "" {
		t.Fatal("builtin wordlist fallback was empty")
	}
	if _, _, err := tool.resolveWordlist("no-such-wordlist"); err == nil {
		t.Fatal("unknown wordlist name was accepted")
	}
}

func TestWebInspectGraphQLIntrospectionFindsIDORCandidates(t *testing.T) {
	tool := newWebInspectTool(testenv.TempDir(t))
	out, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"graphql","input":"{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"mutationType\":{\"name\":\"Mutation\"},\"types\":[{\"kind\":\"OBJECT\",\"name\":\"Query\",\"fields\":[{\"name\":\"user\",\"args\":[{\"name\":\"id\",\"type\":{\"kind\":\"SCALAR\",\"name\":\"ID\"}}],\"type\":{\"kind\":\"OBJECT\",\"name\":\"User\"}},{\"name\":\"health\",\"args\":[],\"type\":{\"kind\":\"SCALAR\",\"name\":\"String\"}}]},{\"kind\":\"OBJECT\",\"name\":\"Mutation\",\"fields\":[{\"name\":\"deleteOrder\",\"args\":[{\"name\":\"orderId\",\"type\":{\"kind\":\"SCALAR\",\"name\":\"ID\"}}],\"type\":{\"kind\":\"SCALAR\",\"name\":\"Boolean\"}}]}]}}}"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"query fields (2)", "user(id:ID)", "mutation fields (1)", "query.user", "mutation.deleteOrder", `user(id: "1")`} {
		if !strings.Contains(out, want) {
			t.Errorf("graphql output missing %q:\n%s", want, out)
		}
	}
}

func TestWebInspectOAuthCallbackFlagsStatePKCEAndFragment(t *testing.T) {
	tool := newWebInspectTool(testenv.TempDir(t))
	in := `{"action":"oauth_callback","input":"https://app.example/cb?code=abc","initial_url":"https://idp.example/authorize?response_type=code&redirect_uri=https%3A%2F%2Fother.example%2Fcb&scope=openid","public_client":true}`
	out, err := tool.Execute(t.Context(), json.RawMessage(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[medium] state:", "[medium] pkce:", "[high] redirect-uri:"} {
		if !strings.Contains(out, want) {
			t.Errorf("oauth output missing %q:\n%s", want, out)
		}
	}
	out, err = tool.Execute(t.Context(), json.RawMessage(`{"action":"oauth_callback","input":"https://app.example/cb#access_token=abc"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "fragment-token") {
		t.Errorf("fragment token not flagged:\n%s", out)
	}
}

func TestWebInspectCookieAuditsFlagsAndEmbeddedJWT(t *testing.T) {
	tool := newWebInspectTool(testenv.TempDir(t))
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.x"
	in, _ := json.Marshal(map[string]string{"action": "cookie", "input": "Set-Cookie: sessionid=" + jwt + "; Path=/; SameSite=None"})
	out, err := tool.Execute(t.Context(), json.RawMessage(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"missing Secure", "missing HttpOnly", "SameSite=None without Secure", "looks like a JWT"} {
		if !strings.Contains(out, want) {
			t.Errorf("cookie output missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "cookie \"") != 1 || strings.Contains(out, "cookie \"Path\"") {
		t.Errorf("cookie attributes were parsed as cookies:\n%s", out)
	}
}

func TestWebInspectReadsWorkspaceFileAndRefusesTraversal(t *testing.T) {
	root := testenv.TempDir(t)
	tool := newWebInspectTool(root)
	if err := os.WriteFile(filepath.Join(root, "cb.txt"), []byte("https://app.example/cb?code=1&state=abcdefgh"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"oauth_callback","path":"cb.txt"}`))
	if err != nil || !strings.Contains(out, "callback audit") {
		t.Fatalf("file input = %q, %v", out, err)
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"oauth_callback","path":"../secret"}`)); err == nil {
		t.Fatal("traversal outside workspace was accepted")
	}
}
