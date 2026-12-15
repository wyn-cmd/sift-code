package serve

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"reasonix/internal/contract/config"
)

const typedCheckKey = "sk-typed-check-0123456789"

// checkSavedProvider points the fixture provider at baseURL and runs the
// whole-connection check through the real assembled kernel and the HTTP handler,
// returning the raw JSON object a frontend receives.
func checkSavedProvider(t *testing.T, baseURL string) (map[string]any, string) {
	t.Helper()
	s := savedProviderServer(t, baseURL)
	srv := httptest.NewServer(operatorHandler(s))
	defer srv.Close()
	resp := postProvider(t, srv.URL, "/providers/check", `{"name":"existing"}`)
	defer resp.Body.Close()
	raw, err := readAllString(resp)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /providers/check = %d: %s", resp.StatusCode, raw)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	return got, raw
}

func savedProviderServer(t *testing.T, baseURL string) *Server {
	t.Helper()
	s := newProviderEditServer(t)
	credentials := config.UserCredentialsPath()
	if err := os.MkdirAll(filepath.Dir(credentials), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credentials, []byte("EXISTING_API_KEY="+typedCheckKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	edit := config.LoadForEdit(config.UserConfigPath())
	entry, ok := edit.Provider("existing")
	if !ok {
		t.Fatal("fixture provider is missing")
	}
	entry.BaseURL = baseURL
	if err := edit.SaveTo(config.UserConfigPath()); err != nil {
		t.Fatal(err)
	}
	s.AllowProviderEdit()
	return s
}

// refusedAddr returns a loopback address nothing is listening on. A port taken
// from a listener and then closed can be handed to another server of the same
// test binary before it is used, so each candidate is dialled once to see it refuse.
func refusedAddr(t *testing.T) string {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return addr
		}
		_ = conn.Close()
	}
	t.Fatal("no loopback port stayed closed")
	return ""
}
