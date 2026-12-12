package sift

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"reasonix/internal/safety/sandbox"
)

//go:embed nornir_runner.py
var nornirRunner []byte

var (
	// ErrNornirNotSetUp means no Nornir interpreter is configured or it is missing.
	ErrNornirNotSetUp = errors.New("nornir is not set up; the user can run: sift-code nornir setup")
	// ErrNornirRejected is a request the host refuses before any device is contacted.
	ErrNornirRejected = errors.New("nornir request refused")
	// ErrNornirOutOfScope means a device address falls outside [sift.nornir] scope.
	ErrNornirOutOfScope = errors.New("device address is outside the Nornir scope; the user can widen it with: sift-code nornir scope add")
	// ErrNornirUnconfined means the OS sandbox could not confine the runner.
	ErrNornirUnconfined = errors.New("nornir refused: the OS sandbox is unavailable on this host")
	// ErrNornirCredentials means the device username or password variable is unset.
	ErrNornirCredentials = errors.New("device credentials are not set in the environment")
	// ErrNornirRunner means the runner exited without an answer the host could read.
	ErrNornirRunner = errors.New("the Nornir runner failed")
)

// nornirPlatforms are the NAPALM core drivers; only these can show a device-computed diff.
var nornirPlatforms = map[string]bool{"ios": true, "iosxr": true, "iosxr_netconf": true, "nxos": true, "nxos_ssh": true, "eos": true, "junos": true}

// nornirOptionalArgs are the NAPALM optional_args an inventory may set; anything
// else (an ssh_config_file, a proxy command) is refused.
var nornirOptionalArgs = map[string]bool{"transport": true, "global_delay_factor": true, "conn_timeout": true, "read_timeout_override": true, "fast_cli": true}

const nornirMaxDevices = 20

// NornirCredentials are the device login values, resolved at call time.
type NornirCredentials struct{ Username, Password, Secret string }

// NornirEndpoint is how the Nornir tools reach devices: through the interpreter
// the user set up, only at addresses Scope covers, with credentials from the
// user's environment.
type NornirEndpoint struct {
	Python      string
	Scope       func() []string
	Credentials func() (NornirCredentials, bool)
	// CredentialHint names the variables to set when Credentials reports none.
	CredentialHint string
}

type nornirDevice struct {
	Name         string         `json:"name"`
	Address      string         `json:"address"`
	Port         int            `json:"port,omitempty"`
	Platform     string         `json:"platform"`
	OptionalArgs map[string]any `json:"optional_args,omitempty"`
}

// inventoryHost is one host as Nornir resolved it, groups and defaults applied.
type inventoryHost struct {
	Name         string         `json:"name"`
	Hostname     string         `json:"hostname"`
	Port         int            `json:"port"`
	Platform     string         `json:"platform"`
	OptionalArgs map[string]any `json:"optional_args"`
}

type nornirHostResult struct {
	Failed bool            `json:"failed"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

type nornirHost struct {
	h  scannerHost
	ep NornirEndpoint
}

// call runs the embedded runner under the sandbox and decodes its answer into out.
// inventory, when set, is written under the work folder and becomes the
// request's inventory_dir, so the runner reads only files the host vetted.
func (n nornirHost) call(ctx context.Context, req map[string]any, network bool, creds NornirCredentials, inventory map[string][]byte, out any) error {
	if strings.TrimSpace(n.ep.Python) == "" {
		return ErrNornirNotSetUp
	}
	if info, err := os.Stat(n.ep.Python); err != nil || info.IsDir() {
		return fmt.Errorf("%w (%s is missing)", ErrNornirNotSetUp, n.ep.Python)
	}
	if !n.h.sb.Enforce() || !sandbox.Available() {
		return ErrNornirUnconfined
	}
	work, err := os.MkdirTemp("", "sift-nornir-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	script, reqFile := filepath.Join(work, "runner.py"), filepath.Join(work, "request.json")
	if inventory != nil {
		dir := filepath.Join(work, "inventory")
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		for name, body := range inventory {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				return err
			}
		}
		req["inventory_dir"] = dir
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if err := os.WriteFile(script, nornirRunner, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(reqFile, body, 0o600); err != nil {
		return err
	}
	spec := n.h.sb
	spec.WriteRoots = []string{work}
	spec.Network = network
	spec.Egress = nil
	env := []string{"SIFT_NORNIR_WORK=" + work, "PYTHONDONTWRITEBYTECODE=1",
		"SIFT_NORNIR_USERNAME_VALUE=" + creds.Username, "SIFT_NORNIR_PASSWORD_VALUE=" + creds.Password, "SIFT_NORNIR_SECRET_VALUE=" + creds.Secret}
	res, err := n.h.runUnder(ctx, spec, n.ep.Python, []string{"-I", "-B", script, reqFile}, env, 10*time.Minute)
	if err != nil {
		return err
	}
	if res.exitCode != 0 || json.Unmarshal(res.stdout, out) != nil {
		return fmt.Errorf("%w (exit %d): %s", ErrNornirRunner, res.exitCode, scrubCredentials(tailLines(res.stderr, 8), creds))
	}
	return nil
}

// devices reads the workspace inventory, keeps the named hosts, and pins each to
// an address inside scope. The runner later sees only what this returns.
func (n nornirHost) devices(ctx context.Context, inventoryDir string, names []string) ([]nornirDevice, error) {
	if len(names) == 0 || len(names) > nornirMaxDevices {
		return nil, fmt.Errorf("%w: name between 1 and %d hosts", ErrNornirRejected, nornirMaxDevices)
	}
	files, err := n.inventoryFiles(inventoryDir)
	if err != nil {
		return nil, err
	}
	var inv struct {
		Hosts []inventoryHost `json:"hosts"`
	}
	if err := n.call(ctx, map[string]any{"action": "inventory"}, false, NornirCredentials{}, files, &inv); err != nil {
		return nil, err
	}
	var scope []string
	if n.ep.Scope != nil {
		scope = n.ep.Scope()
	}
	out := make([]nornirDevice, 0, len(names))
	for _, name := range names {
		i := slices.IndexFunc(inv.Hosts, func(h inventoryHost) bool { return h.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("%w: %q is not in %s", ErrNornirRejected, name, inventoryDir)
		}
		h := inv.Hosts[i]
		if !nornirPlatforms[h.Platform] {
			return nil, fmt.Errorf("%w: %s has platform %q; NAPALM core drivers are %s", ErrNornirRejected, name, h.Platform, strings.Join(slices.Sorted(maps.Keys(nornirPlatforms)), ", "))
		}
		for k, v := range h.OptionalArgs {
			if !nornirOptionalArgs[k] {
				return nil, fmt.Errorf("%w: %s sets optional_args.%s, which the host does not pass to devices", ErrNornirRejected, name, k)
			}
			if _, nested := v.(map[string]any); nested {
				return nil, fmt.Errorf("%w: %s optional_args.%s must be a plain value", ErrNornirRejected, name, k)
			}
		}
		host := strings.ToLower(strings.TrimSpace(h.Hostname))
		ips, err := resolveScanTarget(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if !scopeCovers(scope, host, ips) {
			return nil, fmt.Errorf("%s (%s, %s): %w", name, host, addressList(ips), ErrNornirOutOfScope)
		}
		out = append(out, nornirDevice{Name: name, Address: ips[0].String(), Port: h.Port, Platform: h.Platform, OptionalArgs: h.OptionalArgs})
	}
	return out, nil
}

// inventoryFiles reads hosts.yaml and the optional groups.yaml and defaults.yaml,
// each confined to the workspace with symlinks resolved.
func (n nornirHost) inventoryFiles(inventoryDir string) (map[string][]byte, error) {
	if strings.TrimSpace(inventoryDir) == "" {
		inventoryDir = "inventory"
	}
	files := map[string][]byte{}
	for _, name := range []string{"hosts.yaml", "groups.yaml", "defaults.yaml"} {
		rel, err := n.h.confine(filepath.Join(inventoryDir, name), "")
		switch {
		case errors.Is(err, ErrPathOutsideWorkspace):
			return nil, err
		case err != nil && name == "hosts.yaml":
			return nil, fmt.Errorf("%w: %s has no hosts.yaml", ErrNornirRejected, inventoryDir)
		case err != nil:
			continue
		}
		body, err := os.ReadFile(filepath.Join(n.h.root, rel))
		if err != nil {
			return nil, err
		}
		if len(body) > 1<<20 {
			return nil, fmt.Errorf("%w: %s is over 1 MiB", ErrNornirRejected, name)
		}
		files[name] = body
	}
	return files, nil
}

func (n nornirHost) credentials() (NornirCredentials, error) {
	if n.ep.Credentials != nil {
		if c, ok := n.ep.Credentials(); ok && c.Username != "" && c.Password != "" {
			return c, nil
		}
	}
	return NornirCredentials{}, fmt.Errorf("%w (set %s)", ErrNornirCredentials, n.ep.CredentialHint)
}

// scrubCredentials removes the login values from text a device or library produced.
func scrubCredentials(s string, c NornirCredentials) string {
	for _, v := range []string{c.Password, c.Secret} {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "[REDACTED:device-credential]")
		}
	}
	return s
}
