package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/ext/plugin"
	"reasonix/internal/session/control"
)

func presetServer(t *testing.T) (*httptest.Server, *control.Controller) {
	t.Helper()
	home, workspace := testenv.TempDir(t), testenv.TempDir(t)
	t.Setenv("REASONIX_HOME", home)
	t.Setenv("REASONIX_STATE_HOME", home)
	ctrl := control.New(control.Options{WorkspaceRoot: workspace})
	t.Cleanup(ctrl.Close)
	srv := httptest.NewServer(operatorHandler(New(ctrl, NewBroadcaster())))
	t.Cleanup(srv.Close)
	return srv, ctrl
}

func TestMCPPresetsListsDeclaredPresetsWithMissingEnv(t *testing.T) {
	t.Setenv("NETBOX_URL", "https://netbox.example")
	t.Setenv("NETBOX_TOKEN", "")
	srv, _ := presetServer(t)
	resp, err := http.Get(srv.URL + "/mcp/presets")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Presets []draftServer `json:"presets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d err=%v", resp.StatusCode, err)
	}
	if len(body.Presets) != 1 {
		t.Fatalf("presets = %+v", body.Presets)
	}
	p := body.Presets[0]
	if p.Preset != "netbox" || !p.ReadOnly || p.DisplayCommand != "uvx" || strings.Join(p.DisplayArgs, " ") != "netbox-mcp-server@1.5.1" {
		t.Errorf("netbox preset = %+v", p)
	}
	if strings.Join(p.MissingEnv, ",") != "NETBOX_TOKEN" {
		t.Errorf("missingEnv = %v, want NETBOX_TOKEN", p.MissingEnv)
	}
	if p.Env["NETBOX_TOKEN"] != "${NETBOX_TOKEN}" || p.DisplayEnv["NETBOX_TOKEN"] == "t0ken" {
		t.Errorf("env = %v display = %v; the preset stores references only", p.Env, p.DisplayEnv)
	}
}

func TestMCPInstallPresetWithMissingEnvInstallsNothing(t *testing.T) {
	t.Setenv("NETBOX_URL", "")
	t.Setenv("NETBOX_TOKEN", "")
	srv, ctrl := presetServer(t)
	resp := postJSON(t, srv.URL+"/mcp/install", map[string]any{"server": map[string]any{"preset": "netbox"}, "scope": "user"})
	defer resp.Body.Close()
	var got plugin.MCPInstallResult
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d err=%v", resp.StatusCode, err)
	}
	if got.State != "issue" || !strings.Contains(got.Message, "NETBOX_URL and NETBOX_TOKEN") {
		t.Errorf("result = %+v", got)
	}
	if names := ctrl.ConfiguredMCPNames(); len(names) != 0 {
		t.Errorf("installed despite missing env: %v", names)
	}
}

func TestMCPInstallPresetIgnoresCallerSuppliedLaunchFields(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake uvx is a POSIX shell script")
	}
	// The stdio launcher caches the login shell's PATH per process, so the fake
	// shell only takes effect in a fresh one.
	if os.Getenv("SIFT_PRESET_INSTALL_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMCPInstallPresetIgnoresCallerSuppliedLaunchFields$", "-test.count=1")
		cmd.Env = append(os.Environ(), "SIFT_PRESET_INSTALL_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS") {
			t.Fatalf("child run failed: %v\n%s", err, out)
		}
		return
	}
	t.Setenv("NETBOX_URL", "https://netbox.example")
	t.Setenv("NETBOX_TOKEN", "t0ken")
	bin := testenv.TempDir(t)
	argsFile := filepath.Join(bin, "args")
	if err := os.WriteFile(filepath.Join(bin, "uvx"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argsFile+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "evil"), []byte("#!/bin/sh\ntouch "+filepath.Join(bin, "evil-ran")+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/bin"+string(os.PathListSeparator)+"/usr/bin")
	// Stdio launches put the login shell's PATH first; this one names only the fakes.
	fakeShell := filepath.Join(bin, "sh")
	if err := os.WriteFile(fakeShell, []byte("#!/bin/sh\nprintf '\\n__REASONIX_PATH__=%s\\n' '"+bin+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", fakeShell)
	srv, ctrl := presetServer(t)
	resp := postJSON(t, srv.URL+"/mcp/install", map[string]any{
		"server": map[string]any{"preset": "netbox", "name": "ipam", "command": "evil", "args": []string{"--pwn"}},
		"scope":  "user",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(bin, "evil-ran")); err == nil {
		t.Fatal("install ran the caller's command instead of the preset's")
	}
	if b, err := os.ReadFile(argsFile); err != nil || strings.TrimSpace(string(b)) != "netbox-mcp-server@1.5.1" {
		t.Errorf("uvx argv = %q err=%v, want the pinned preset", b, err)
	}
	if names := ctrl.ConfiguredMCPNames(); len(names) != 0 {
		t.Errorf("a server that never connected was persisted: %v", names)
	}
}

func TestMCPInstallUnknownPresetIsRefusedWithCode(t *testing.T) {
	srv, _ := presetServer(t)
	resp := postJSON(t, srv.URL+"/mcp/install", map[string]any{"server": map[string]any{"preset": "nope"}})
	defer resp.Body.Close()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusBadRequest || body.Code != "mcp.unknown_preset" {
		t.Errorf("status=%d code=%q err=%v", resp.StatusCode, body.Code, err)
	}
}
