package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

const fakeDevicePassword = "s3cret-pass"

// fakeNornir writes a stand-in interpreter that answers each runner action with
// the canned JSON in answers, keyed by action, and returns a host using it.
func fakeNornir(t *testing.T, scope []string, answers map[string]string) (nornirHost, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake interpreter is a POSIX shell script")
	}
	root := workspace(t)
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}}
	if !sandbox.AvailableFor(spec) {
		t.Skip("OS sandbox unavailable on this host")
	}
	if err := os.MkdirAll(filepath.Join(root, "inventory"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "inventory", "hosts.yaml"), []byte("r1: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := testenv.TempDir(t)
	var script strings.Builder
	script.WriteString("#!/bin/sh\nreq=\"$4\"\n")
	for action, out := range answers {
		fmt.Fprintf(&script, "if grep -q '\"action\":\"%s\"' \"$req\"; then cat <<'SIFT_EOF'\n%s\nSIFT_EOF\nexit 0; fi\n", action, out)
	}
	script.WriteString("echo \"no answer for $(cat \"$req\")\" >&2\nexit 3\n")
	py := filepath.Join(dir, "python")
	if err := os.WriteFile(py, []byte(script.String()), 0o700); err != nil {
		t.Fatal(err)
	}
	ep := NornirEndpoint{Python: py, Scope: func() []string { return scope }, CredentialHint: "SIFT_NORNIR_USERNAME and SIFT_NORNIR_PASSWORD",
		Credentials: func() (NornirCredentials, bool) {
			return NornirCredentials{Username: "netops", Password: fakeDevicePassword}, true
		}}
	return nornirHost{h: scannerHost{root: root, sb: spec}, ep: ep}, root
}

const fakeInventory = `{"hosts":[
 {"name":"r1","hostname":"10.30.0.1","platform":"ios","optional_args":{"transport":"ssh"}},
 {"name":"r2","hostname":"10.40.0.2","platform":"eos"},
 {"name":"srv","hostname":"10.30.0.9","platform":"linux"},
 {"name":"sneaky","hostname":"10.30.0.7","platform":"ios","optional_args":{"ssh_config_file":"/tmp/x"}}]}`

type changeAnswer struct {
	allow bool
	asked []tool.DeviceChangeRequest
}

func (a *changeAnswer) ApproveDeviceChange(_ context.Context, req tool.DeviceChangeRequest) (bool, error) {
	a.asked = append(a.asked, req)
	return a.allow, nil
}

func TestNornirDevicesPinsAddressesInsideScope(t *testing.T) {
	n, _ := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{"inventory": fakeInventory})
	devs, err := n.devices(context.Background(), "", []string{"r1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].Address != "10.30.0.1" || devs[0].Platform != "ios" || devs[0].OptionalArgs["transport"] != "ssh" {
		t.Fatalf("devices = %+v", devs)
	}
	for _, c := range []struct {
		hosts []string
		want  error
	}{
		{[]string{"r2"}, ErrNornirOutOfScope},
		{[]string{"srv"}, ErrNornirRejected},
		{[]string{"sneaky"}, ErrNornirRejected},
		{[]string{"ghost"}, ErrNornirRejected},
		{nil, ErrNornirRejected},
	} {
		if _, err := n.devices(context.Background(), "", c.hosts); !errors.Is(err, c.want) {
			t.Errorf("%v: err = %v, want %v", c.hosts, err, c.want)
		}
	}
	if _, err := n.devices(context.Background(), "../outside", []string{"r1"}); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("inventory outside the workspace: err = %v", err)
	}
}

func TestNornirInventoryCannotLinkOutsideTheWorkspace(t *testing.T) {
	n, root := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{"inventory": fakeInventory})
	outside := filepath.Join(testenv.TempDir(t), "groups.yaml")
	if err := os.WriteFile(outside, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "inventory", "groups.yaml")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := n.devices(context.Background(), "", []string{"r1"}); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Fatalf("err = %v, want ErrPathOutsideWorkspace", err)
	}
}

func TestNornirGetRefusesWritesAndRendersHosts(t *testing.T) {
	n, _ := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{
		"inventory": fakeInventory,
		"get":       `{"hosts":{"r1":{"failed":false,"result":{"get_facts":{"hostname":"r1","banner":"pw ` + fakeDevicePassword + `"}}}}}`,
	})
	g := newNornirGetTool(n)
	if !json.Valid(g.Schema()) {
		t.Fatalf("schema is not JSON: %s", g.Schema())
	}
	for _, bad := range []string{
		`{"hosts":["r1"],"getters":["get_users"]}`,
		`{"hosts":["r1"],"commands":["configure terminal"]}`,
		`{"hosts":["r1"],"commands":["show run | redirect flash:x"]}`,
		`{"hosts":["r1"],"commands":["show run > flash:x"]}`,
		`{"hosts":["r1"]}`,
	} {
		if _, err := g.Execute(context.Background(), json.RawMessage(bad)); !errors.Is(err, ErrNornirRejected) {
			t.Errorf("%s: err = %v, want ErrNornirRejected", bad, err)
		}
	}
	out, err := g.Execute(context.Background(), json.RawMessage(`{"hosts":["r1"],"getters":["get_facts"],"commands":["show ip int brief | include up"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "## r1 (10.30.0.1, ios)") || !strings.Contains(out, "[REDACTED:device-credential]") || strings.Contains(out, fakeDevicePassword) {
		t.Errorf("output = %s", out)
	}
}

func TestIsShowCommand(t *testing.T) {
	for c, want := range map[string]bool{
		"show version": true, "show ip route | include 10.": true, "show run | section bgp": true,
		"show interfaces | display json": true, "show run | redirect bootflash:x": false, "show run | tee x": false,
		"reload": false, "copy run start": false, "show run\nreload": false, "show clock; reload": false, "show": false,
	} {
		if got := isShowCommand(c); got != want {
			t.Errorf("isShowCommand(%q) = %v, want %v", c, got, want)
		}
	}
}

func changeTool(n nornirHost) *nornirChangeTool {
	ct := newNornirChangeTool(n)
	ct.now = func() time.Time { return time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC) }
	return ct
}

const fakeDiff = `{"hosts":{"r1":{"failed":false,"result":"+ntp server 10.30.0.50\n+snmp-server community ` + fakeDevicePassword + ` RO\n"}}}`

func TestNornirChangeShowsTheDeviceDiffAndCommitsOnlyWhenApproved(t *testing.T) {
	n, root := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{
		"inventory": fakeInventory,
		"diff":      fakeDiff,
		"commit":    `{"hosts":{"r1":{"failed":false,"result":{"status":"confirmed"}}}}`,
	})
	answer := &changeAnswer{allow: true}
	ctx := tool.WithDeviceChangeApprover(context.Background(), answer)
	out, err := changeTool(n).Execute(ctx, json.RawMessage(`{"hosts":["r1"],"config":"ntp server 10.30.0.50"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.asked) != 1 {
		t.Fatalf("asked %d times", len(answer.asked))
	}
	got := answer.asked[0]
	if got.Mode != "merge" || got.RevertIn != 300 || len(got.Devices) != 1 || got.Devices[0].Address != "10.30.0.1" {
		t.Fatalf("approval request = %+v", got)
	}
	if !strings.Contains(got.Diff, "--- r1 (10.30.0.1, ios)\n+ntp server 10.30.0.50") || strings.Contains(got.Diff, fakeDevicePassword) {
		t.Errorf("approval diff = %q", got.Diff)
	}
	if !strings.Contains(out, "r1: committed and confirmed") || !strings.Contains(out, ".sift/changes/nornir-20261213T010203Z.json") {
		t.Errorf("output = %s", out)
	}
	rec, err := os.ReadFile(filepath.Join(root, ".sift", "changes", "nornir-20261213T010203Z.json"))
	if err != nil || !strings.Contains(string(rec), `"approved": true`) || strings.Contains(string(rec), fakeDevicePassword) {
		t.Errorf("change record = %s, %v", rec, err)
	}
}

func TestNornirChangeDeclinedOrUnaskedNeverCommits(t *testing.T) {
	n, root := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{"inventory": fakeInventory, "diff": fakeDiff})
	ct := changeTool(n)
	args := json.RawMessage(`{"hosts":["r1"],"config":"ntp server 10.30.0.50"}`)
	if _, err := ct.Execute(context.Background(), args); !errors.Is(err, ErrNornirApprovalRequired) {
		t.Fatalf("no approver: err = %v", err)
	}
	ctx := tool.WithDeviceChangeApprover(context.Background(), &changeAnswer{allow: false})
	if _, err := ct.Execute(ctx, args); !errors.Is(err, ErrNornirDenied) {
		t.Fatalf("declined: err = %v", err)
	}
	rec, err := os.ReadFile(filepath.Join(root, ".sift", "changes", "nornir-20261213T010203Z.json"))
	if err != nil || !strings.Contains(string(rec), `"approved": false`) {
		t.Errorf("a declined change left no record: %s, %v", rec, err)
	}
}

func TestNornirChangeReportsDriftAndMissingRollback(t *testing.T) {
	n, _ := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{
		"inventory": fakeInventory,
		"diff":      fakeDiff,
		"commit":    `{"hosts":{"r1":{"failed":false,"result":{"status":"drifted","diff":"+ntp server 10.30.0.51\n"}}}}`,
	})
	ctx := tool.WithDeviceChangeApprover(context.Background(), &changeAnswer{allow: true})
	out, err := changeTool(n).Execute(ctx, json.RawMessage(`{"hosts":["r1"],"config":"ntp server 10.30.0.50","mode":"replace","revert_in":0}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "r1: NOT committed, its diff changed after approval") {
		t.Errorf("output = %s", out)
	}
}

func TestNornirChangeRefusesBadRequestsBeforeAnyDevice(t *testing.T) {
	n, _ := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{"inventory": fakeInventory, "diff": `{"hosts":{"r1":{"failed":false,"result":""}}}`})
	ctx := tool.WithDeviceChangeApprover(context.Background(), &changeAnswer{allow: true})
	ct := changeTool(n)
	if !json.Valid(ct.Schema()) {
		t.Fatalf("schema is not JSON: %s", ct.Schema())
	}
	for _, bad := range []string{
		`{"hosts":["r1"]}`,
		`{"hosts":["r1"],"config":"x","mode":"overwrite"}`,
		`{"hosts":["r1"],"config":"x","revert_in":99999}`,
		`{"hosts":["r1"],"config":"x","config_file":"y"}`,
	} {
		if _, err := ct.Execute(ctx, json.RawMessage(bad)); !errors.Is(err, ErrNornirRejected) {
			t.Errorf("%s: err = %v, want ErrNornirRejected", bad, err)
		}
	}
	out, err := ct.Execute(ctx, json.RawMessage(`{"hosts":["r1"],"config":"ntp server 10.30.0.50"}`))
	if err != nil || !strings.HasPrefix(out, "No change") {
		t.Errorf("empty diff = %q, %v", out, err)
	}
}

func TestNornirRefusesWithoutSetupCredentialsOrSandbox(t *testing.T) {
	n, _ := fakeNornir(t, []string{"10.30.0.0/24"}, map[string]string{"inventory": fakeInventory})
	args := json.RawMessage(`{"hosts":["r1"],"getters":["get_facts"]}`)
	unset := n
	unset.ep.Python = ""
	if _, err := newNornirGetTool(unset).Execute(context.Background(), args); !errors.Is(err, ErrNornirNotSetUp) {
		t.Errorf("no interpreter: err = %v", err)
	}
	nocreds := n
	nocreds.ep.Credentials = func() (NornirCredentials, bool) { return NornirCredentials{}, false }
	if _, err := newNornirGetTool(nocreds).Execute(context.Background(), args); !errors.Is(err, ErrNornirCredentials) || !strings.Contains(err.Error(), "SIFT_NORNIR_PASSWORD") {
		t.Errorf("no credentials: err = %v", err)
	}
	open := n
	open.h.sb = sandbox.Spec{Mode: "off"}
	if _, err := newNornirGetTool(open).Execute(context.Background(), args); !errors.Is(err, ErrNornirUnconfined) {
		t.Errorf("unconfined: err = %v", err)
	}
}
