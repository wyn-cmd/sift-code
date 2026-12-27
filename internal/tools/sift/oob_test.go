package sift

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestOOBProbeDisabledWithoutListenAddr(t *testing.T) {
	tool := newOOBProbeTool(testenv.TempDir(t), OOBEndpoint{})
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"status"}`)); !errors.Is(err, ErrOOBDisabled) {
		t.Fatalf("status error = %v, want ErrOOBDisabled", err)
	}
}

func TestOOBProbeRecordsCallbackAndBriefsToken(t *testing.T) {
	root := testenv.TempDir(t)
	addr := "127.0.0.1:0"
	tool := newOOBProbeTool(root, OOBEndpoint{Config: func() OOBConfig {
		return OOBConfig{ListenAddr: addr, PublicBaseURL: ""}
	}})
	out, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"create","label":"ssrf-avatar"}`))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.Contains(out, "token=oob_") || !strings.Contains(out, "callback_url=http://127.0.0.1:") {
		t.Fatalf("create output = %q", out)
	}
	var token, callback string
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "token="); ok {
			token = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "callback_url="); ok {
			callback = strings.TrimSpace(v)
		}
	}
	if token == "" || callback == "" {
		t.Fatalf("could not parse create output: %q", out)
	}
	resp, err := http.Post(callback+"?x=1", "text/plain", strings.NewReader("hello oob with secret token=abc123"))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("callback status=%d body=%q, want 204 empty", resp.StatusCode, body)
	}
	check, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"check","token":"`+token+`"}`))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(check, "1 callback(s)") || !strings.Contains(check, "POST") || !strings.Contains(check, "<token>") || !strings.Contains(check, "body_preview=") {
		t.Fatalf("check output = %q", check)
	}
	wait, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"wait","token":"`+token+`","since_id":1,"timeout_sec":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wait, "no callbacks within") {
		t.Fatalf("wait for already-seen callback = %q", wait)
	}
	// Unknown token gets 404 at the listener, not a callback record.
	badResp, err := http.Get(strings.Replace(callback, token, "oob_00000000000000000000000000000000", 1))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token status = %d, want 404", badResp.StatusCode)
	}
	other := newOOBProbeTool(testenv.TempDir(t), OOBEndpoint{Config: func() OOBConfig {
		return OOBConfig{ListenAddr: addr}
	}})
	if _, err := other.Execute(t.Context(), json.RawMessage(`{"action":"check","token":"`+token+`"}`)); !errors.Is(err, ErrOOBUnknownToken) {
		t.Fatalf("other workspace check error = %v, want ErrOOBUnknownToken", err)
	}
	list, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"list"}`))
	if err != nil || !strings.Contains(list, "oob probes: 1") {
		t.Fatalf("list = %q err=%v", list, err)
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"clear","token":"`+token+`"}`)); err != nil {
		t.Fatal(err)
	}
	status, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"status"}`))
	if err != nil || !strings.Contains(status, "workspace_probes=0") {
		t.Fatalf("status after clear = %q err=%v", status, err)
	}
	closeOOBHub(addr)
}

func TestOOBProbeRejectsBadConfigAndArguments(t *testing.T) {
	tool := newOOBProbeTool(testenv.TempDir(t), OOBEndpoint{Config: func() OOBConfig {
		return OOBConfig{ListenAddr: "127.0.0.1:0", PublicBaseURL: "ftp://bad"}
	}})
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"list"}`)); !errors.Is(err, ErrOOBConfig) {
		t.Fatalf("bad base url error = %v, want ErrOOBConfig", err)
	}
	tool2 := newOOBProbeTool(testenv.TempDir(t), OOBEndpoint{Config: func() OOBConfig { return OOBConfig{ListenAddr: "127.0.0.1:0"} }})
	if _, err := tool2.Execute(t.Context(), json.RawMessage(`{"action":"check","token":"not-a-token"}`)); !errors.Is(err, ErrOOBRejected) {
		t.Fatalf("bad token argument error = %v", err)
	}
	closeOOBHub("127.0.0.1:0")
}
