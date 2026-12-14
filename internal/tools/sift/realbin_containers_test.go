//go:build realbin

package sift

// Tools that start their own containers run on the host, not inside the
// realbin image; SIFT_REALBIN_CONTAINERS=1 opts in because they pull images.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
)

func needContainers(t *testing.T) string {
	t.Helper()
	if os.Getenv("SIFT_REALBIN_CONTAINERS") != "1" {
		t.Skip("SIFT_REALBIN_CONTAINERS=1 runs the container-launching tools")
	}
	for _, rt := range []string{"podman", "docker"} {
		if _, err := exec.LookPath(rt); err == nil {
			return rt
		}
	}
	t.Fatal("no container runtime")
	return ""
}

const batfishRouter = `hostname %s
!
interface GigabitEthernet0/0
 ip address %s 255.255.255.252
!
router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
!
`

func TestRealContainerBatfish(t *testing.T) {
	rt := needContainers(t)
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{
		"net/r1.cfg": fmt.Sprintf(batfishRouter, "r1", "10.0.0.1"),
		"net/r2.cfg": fmt.Sprintf(batfishRouter, "r2", "10.0.0.2"),
	})
	ep := BatfishEndpoint{Runtime: rt, Port: 19996, Memory: "4g"}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = StopBatfish(ctx, ep)
	})
	asked := 0
	ctx := tool.WithContainerStartApprover(context.Background(), approverFunc(func(tool.ContainerStartRequest) (bool, error) {
		asked++
		return true, nil
	}))
	tl := newBatfishQueryTool(root, ep)
	run := func(args string) string {
		t.Helper()
		out, err := tl.Execute(ctx, json.RawMessage(args))
		if err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		t.Logf("%s ->\n%s", args, out)
		return out
	}
	wantAll(t, run(`{"question":"nodeProperties","config_dir":"net","timeout_sec":900}`), "r1", "r2")
	wantAll(t, run(`{"question":"ospfSessionCompatibility","config_dir":"net","timeout_sec":900}`), "r1", "r2")
	if asked != 1 {
		t.Errorf("start approval asked %d times, want once (the second call reuses the running service)", asked)
	}
}

// TestRealServiceSuzieQ talks to a live sq-rest-server that run.sh starts over
// SuzieQ's demo network data.
func TestRealServiceSuzieQ(t *testing.T) {
	base := os.Getenv("SIFT_REALBIN_SUZIEQ_URL")
	if base == "" {
		t.Skip("SIFT_REALBIN_SUZIEQ_URL is unset; run.sh starts the SuzieQ server")
	}
	key := os.Getenv("SIFT_REALBIN_SUZIEQ_KEY")
	tl := newSuzieQQueryTool(SuzieQEndpoint{URL: base, KeyEnv: "SIFT_REALBIN_SQ_KEY", VerifyTLS: true, Key: func() (string, bool) { return key, key != "" }})
	wantAll(t, execTool(t, tl, `{"table":"device","filters":{"hostname":["leaf01","spine01"],"columns":["hostname","namespace","os"]}}`), "leaf01", "spine01")
	wantAll(t, execTool(t, tl, `{"table":"bgp","verb":"summarize"}`), "bgp")
	wantAll(t, execTool(t, tl, `{"table":"route","verb":"lpm","filters":{"address":"10.0.0.11","namespace":"ospf-ibgp"}}`), "10.0.0.11")
	out := execTool(t, tl, `{"table":"interface","filters":{"state":"up","columns":["hostname","ifname","state"]},"max_rows":3}`)
	if !strings.Contains(out, "up") {
		t.Errorf("interface filter returned no up rows:\n%s", out)
	}
	key = "wrong-key"
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"table":"device"}`)); !errors.Is(err, ErrSuzieQUnauthorized) {
		t.Errorf("wrong key: got %v, want ErrSuzieQUnauthorized", err)
	}
}

// fakeEAPI answers Arista eAPI JSON-RPC the way a vEOS switch does for the
// commands NAPALM's eos driver sends: the device is fake, the stack is real.
func fakeEAPI(t *testing.T, user, pass string) *httptest.Server {
	t.Helper()
	answers := map[string]any{
		"show version":    map[string]any{"modelName": "vEOS-lab", "version": "4.30.1F", "internalVersion": "4.30.1F-sift", "serialNumber": "SIFTREALBIN1", "systemMacAddress": "00:1c:73:00:00:01", "bootupTimestamp": float64(time.Now().Add(-time.Hour).Unix()), "memTotal": 2000000, "memFree": 1000000},
		"show hostname":   map[string]any{"hostname": "sift-r1", "fqdn": "sift-r1.lab.example"},
		"show interfaces": map[string]any{"interfaces": map[string]any{"Ethernet1": map[string]any{}, "Management1": map[string]any{}}},
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     any `json:"id"`
			Params struct {
				Cmds   []json.RawMessage `json:"cmds"`
				Format string            `json:"format"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := make([]any, 0, len(req.Params.Cmds))
		for _, raw := range req.Params.Cmds {
			var cmd string
			if json.Unmarshal(raw, &cmd) != nil {
				var obj struct {
					Cmd string `json:"cmd"`
				}
				_ = json.Unmarshal(raw, &obj)
				cmd = obj.Cmd
			}
			switch {
			case req.Params.Format == "text":
				results = append(results, map[string]any{"output": "sift-r1 output for: " + cmd + "\n"})
			case answers[cmd] != nil:
				results = append(results, answers[cmd])
			default:
				results = append(results, map[string]any{})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": results})
	}))
	// Device scans refuse loopback, so the switch listens on a LAN address.
	ln, err := net.Listen("tcp", hostIPv4(t)+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	return srv
}

func hostIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return ""
}

// TestRealServiceNornir runs nornir_get through the venv "sift-code nornir
// setup" built (pinned nornir, nornir-napalm & napalm) against fakeEAPI.
func TestRealServiceNornir(t *testing.T) {
	python := os.Getenv("SIFT_REALBIN_NORNIR_PYTHON")
	if python == "" {
		t.Skip("SIFT_REALBIN_NORNIR_PYTHON is unset; run.sh builds the venv with sift-code nornir setup")
	}
	const user, pass = "sift", "s3cr3t-device-pw"
	srv := fakeEAPI(t, user, pass)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{"inventory/hosts.yaml": fmt.Sprintf(`r1:
  hostname: %s
  port: %s
  platform: eos
  connection_options:
    napalm:
      extras:
        optional_args:
          transport: http
`, u.Hostname(), u.Port())})
	spec := sandbox.Spec{Mode: "enforce", WriteRoots: []string{root}, Network: true}
	if !sandbox.AvailableFor(spec) {
		t.Fatal("nornir needs the OS sandbox")
	}
	scope := []string{u.Hostname()}
	creds := NornirCredentials{Username: user, Password: pass}
	n := nornirHost{h: scannerHost{root: root, sb: spec}, ep: NornirEndpoint{Python: python,
		Scope:       func() []string { return scope },
		Credentials: func() (NornirCredentials, bool) { return creds, true }}}
	tl := newNornirGetTool(n)
	out := execTool(t, tl, `{"hosts":["r1"],"getters":["get_facts"],"commands":["show running-config | include hostname"]}`)
	wantAll(t, out, "sift-r1", "vEOS-lab", "SIFTREALBIN1", "Ethernet1", "sift-r1 output for: show running-config | include hostname")
	wantNone(t, out, pass)

	creds.Password = "wrong"
	if out, err := tl.Execute(context.Background(), json.RawMessage(`{"hosts":["r1"],"getters":["get_facts"]}`)); err == nil && !strings.Contains(out, "failed") {
		t.Errorf("a refused login read as success:\n%s", out)
	}
	scope = []string{"192.0.2.0/24"}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"hosts":["r1"],"getters":["get_facts"]}`)); !errors.Is(err, ErrNornirOutOfScope) {
		t.Errorf("out-of-scope device: got %v", err)
	}
}

// TestRealContainerVolatility runs volatility_inspect against a real Volatility 3
// image (services.sh builds a pinned one) on a synthetic dump holding one banner.
func TestRealContainerVolatility(t *testing.T) {
	rt := needContainers(t)
	image := os.Getenv("SIFT_REALBIN_VOL_IMAGE")
	if image == "" {
		t.Skip("SIFT_REALBIN_VOL_IMAGE unset; services.sh builds one")
	}
	root := testenv.TempDir(t)
	dump := make([]byte, 1<<20)
	banner := "Linux version 6.8.0-sift-realbin (builder@sift) (gcc (Debian 14.2.0) 14.2.0) #1 SMP PREEMPT_DYNAMIC\n"
	copy(dump[0x10000:], banner)
	if err := os.WriteFile(filepath.Join(root, "mem.raw"), dump, 0o644); err != nil {
		t.Fatal(err)
	}
	tool := newVolatilityInspectTool(root, VolatilityEndpoint{Runtime: rt, Image: image, Memory: "1g", CPUs: "1"})
	out := execTool(t, tool, `{"image":"mem.raw","plugin":"banners.Banners","timeout_seconds":300}`)
	wantAll(t, out, "6.8.0-sift-realbin", "65536")
	out = execTool(t, tool, `{"image":"mem.raw","plugin":"banners.Banners","filter":"no-such-kernel","timeout_seconds":300}`)
	wantNone(t, out, "6.8.0-sift-realbin")

	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"image":"mem.raw","plugin":"windows.hashdump"}`)); err == nil {
		t.Error("a credential dumper ran")
	}
	missing := newVolatilityInspectTool(root, VolatilityEndpoint{Runtime: rt, Image: "localhost/sift-realbin-absent:0"})
	if _, err := missing.Execute(context.Background(), json.RawMessage(`{"image":"mem.raw","plugin":"banners.Banners"}`)); !errors.Is(err, ErrVolatilityImageMissing) {
		t.Errorf("absent image: %v", err)
	}
	ps, _ := exec.Command(rt, "ps", "-a", "--filter", "name=sift-code-vol-", "--format", "{{.Names}}").Output()
	if s := strings.TrimSpace(string(ps)); s != "" {
		t.Errorf("containers left behind: %s", s)
	}
}
