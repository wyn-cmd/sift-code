package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseFfufTarget(t *testing.T) {
	urlStr, host, err := parseFfufTarget("https://app.example/api")
	if err != nil {
		t.Fatal(err)
	}
	if host != "app.example" || urlStr != "https://app.example/api/FUZZ" {
		t.Fatalf("got url=%q host=%q", urlStr, host)
	}

	urlStr, host, err = parseFfufTarget("http://127.0.0.1:8080/?id=FUZZ")
	if err != nil {
		t.Fatal(err)
	}
	if host != "127.0.0.1" || urlStr != "http://127.0.0.1:8080/?id=FUZZ" {
		t.Fatalf("got url=%q host=%q", urlStr, host)
	}

	if _, _, err := parseFfufTarget("app.example"); err == nil {
		t.Fatal("expected error for non-URL target")
	}
}

func TestBuildFfufFilterArgs(t *testing.T) {
	args, err := buildFfufFilterArgs(ffufArgs{
		Method:      "post",
		MatchCodes:  "200,302",
		FilterSize:  "123,456",
		Extensions:  ".php,.bak",
		VhostDomain: "example.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-X POST", "-mc 200,302", "-fs 123,456", "-e .php,.bak", "-H Host: FUZZ.example.internal"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args %q missing %q", joined, want)
		}
	}

	if _, err := buildFfufFilterArgs(ffufArgs{MatchCodes: "200;rm"}); err == nil {
		t.Fatal("expected error for invalid match_codes")
	}
	if _, err := buildFfufFilterArgs(ffufArgs{Method: "TRACE"}); err == nil {
		t.Fatal("expected error for unsupported method")
	}
}

func TestFfufRefusesOutOfScopeWithoutApprover(t *testing.T) {
	root := workspace(t, "wl.txt")
	tool := newFfufFuzzTool(
		scannerHost{root: root, eng: testAuthority, limits: &targetLimits{}},
		FfufEndpoint{Scope: func() []string { return []string{"10.0.0.1"} }},
	)
	_, err := tool.Execute(context.Background(), json.RawMessage(`{"target":"http://127.0.0.1:8080/FUZZ","wordlist":"wl.txt"}`))
	if err == nil {
		t.Fatal("expected refusal without approver or scope")
	}
}

func TestFfufReadsRequestFileAuthAndBuildsArgs(t *testing.T) {
	root := workspace(t, "req.http")
	raw := "POST /search?q=1 HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer SECRETTOKEN\r\nCookie: session=COOKIEVAL\r\nContent-Type: application/json\r\n\r\n{\"id\":\"BODYSECRET\"}"
	if err := os.WriteFile(filepath.Join(root, "req.http"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := loadFfufRequestFile(root, "req.http")
	if err != nil {
		t.Fatal(err)
	}
	if in.target != "https://app.example/search?q=1" || in.method != "POST" || in.body != `{"id":"BODYSECRET"}` || in.cookies != "session=COOKIEVAL" {
		t.Fatalf("request file input = %+v", in)
	}
	for _, secret := range []string{"Bearer SECRETTOKEN", "session=COOKIEVAL", "COOKIEVAL", `{"id":"BODYSECRET"}`} {
		if !slices.Contains(in.secrets, secret) {
			t.Errorf("secrets %v lack %q", in.secrets, secret)
		}
	}
	args, err := buildFfufFilterArgs(ffufArgs{
		Target:  in.target,
		Method:  in.method,
		Headers: in.headers,
		Cookies: in.cookies,
		Body:    in.body,
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-X POST", "-H Authorization: Bearer SECRETTOKEN", "-H Cookie: session=COOKIEVAL", "-H Content-Type: application/json", `-d {"id":"BODYSECRET"}`} {
		if !strings.Contains(joined, want) {
			t.Errorf("args lack %q:\n%s", want, joined)
		}
	}
	if _, err := buildFfufFilterArgs(ffufArgs{Headers: map[string]string{"X-Test": "ok\r\nInjected: 1"}}); err == nil {
		t.Error("CRLF header value accepted")
	}
	if _, err := buildFfufFilterArgs(ffufArgs{Headers: map[string]string{"Bad Header": "x"}}); err == nil {
		t.Error("invalid header name accepted")
	}
	if _, _, err := parseFfufTarget("https://app.example/search?q=1"); err == nil {
		t.Error("a query target without FUZZ was accepted")
	}
}

func TestRenderFfufResults(t *testing.T) {
	out := renderFfufResults("10.0.0.5", nil, []ffufResult{
		{URL: "http://10.0.0.5/login", Status: 200, Length: 512, Words: 40, Lines: 12},
		{URL: "http://10.0.0.5/admin", Status: 403, Length: 128, Words: 10, Lines: 4},
	}, ".sift/scans/ffuf-1.json", nil, 50)
	for _, want := range []string{"2 matched", ".sift/scans/ffuf-1.json", "[200] http://10.0.0.5/login", "[403] http://10.0.0.5/admin"} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q:\n%s", want, out)
		}
	}
}
