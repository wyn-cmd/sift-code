package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"reasonix/internal/contract/tool"
)

var (
	// ErrNornirApprovalRequired means no person could be asked to approve the change.
	ErrNornirApprovalRequired = errors.New("device changes need a person to approve them, and nobody can be asked in this session")
	// ErrNornirDenied means the person declined the change; nothing was committed.
	ErrNornirDenied = errors.New("the user declined the change; nothing was committed")
	// ErrNornirDiffTooLarge means the diff is too long to show for approval.
	ErrNornirDiffTooLarge = errors.New("the change is too large to show for approval; split it into smaller changes")
)

const (
	nornirMaxDiff       = 16000
	nornirMaxConfig     = 64 << 10
	nornirDefaultRevert = 300
)

type nornirChangeTool struct {
	n   nornirHost
	now func() time.Time
}

func newNornirChangeTool(n nornirHost) *nornirChangeTool {
	return &nornirChangeTool{n: n, now: time.Now}
}

func (t *nornirChangeTool) Name() string { return "nornir_change" }
func (t *nornirChangeTool) Description() string {
	return "Change the configuration of network devices in a workspace Nornir inventory through NAPALM. Each device computes the diff of the candidate; the user approves that diff before anything is committed, and nothing commits if a device's diff changes after approval. With revert_in, a device that stops answering after the commit rolls back on its own. Devices must be inside the user's Nornir scope."
}
func (t *nornirChangeTool) ReadOnly() bool { return false }
func (t *nornirChangeTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{` +
		`"inventory_dir":{"type":"string","description":"Workspace folder with hosts.yaml; default inventory"},` +
		`"hosts":{"type":"array","items":{"type":"string"},"description":"Inventory host names to change, 1 to 20"},` +
		`"config":{"type":"string","description":"Candidate configuration text in the devices' own syntax"},` +
		`"config_file":{"type":"string","description":"Workspace file holding the candidate instead of config"},` +
		`"mode":{"type":"string","enum":["merge","replace"],"description":"merge (default) adds to the running config; replace makes the candidate the whole config"},` +
		`"revert_in":{"type":"integer","description":"Seconds before an unconfirmed commit rolls back, default 300, 0 for none; devices whose driver cannot do this are not committed"}},"required":["hosts"]}`)
}

type nornirChangeArgs struct {
	InventoryDir string   `json:"inventory_dir"`
	Hosts        []string `json:"hosts"`
	Config       string   `json:"config"`
	ConfigFile   string   `json:"config_file"`
	Mode         string   `json:"mode"`
	RevertIn     *int     `json:"revert_in"`
}

func (t *nornirChangeTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a nornirChangeArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("nornir_change: %w: %w", ErrNornirRejected, err)
	}
	candidate, mode, revert, err := t.candidate(a)
	if err != nil {
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	approver, ok := tool.DeviceChangeApproverFrom(ctx)
	if !ok {
		return "", fmt.Errorf("nornir_change: %w", ErrNornirApprovalRequired)
	}
	creds, err := t.n.credentials()
	if err != nil {
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	devs, err := t.n.devices(ctx, a.InventoryDir, a.Hosts)
	if err != nil {
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	req := map[string]any{"action": "diff", "devices": devs, "mode": mode, "config": candidate}
	var diffs struct {
		Hosts map[string]nornirHostResult `json:"hosts"`
	}
	if err := t.n.call(ctx, req, true, creds, nil, &diffs); err != nil {
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	expected, shown, failures := map[string]string{}, &strings.Builder{}, []string{}
	for _, d := range devs {
		r := diffs.Hosts[d.Name]
		var diff string
		if r.Failed || json.Unmarshal(r.Result, &diff) != nil {
			failures = append(failures, fmt.Sprintf("%s: %s", d.Name, scrubCredentials(r.Error, creds)))
			continue
		}
		expected[d.Name] = diff
		if strings.TrimSpace(diff) != "" {
			fmt.Fprintf(shown, "--- %s (%s, %s)\n%s\n", d.Name, d.Address, d.Platform, strings.TrimRight(diff, "\n"))
		}
	}
	if len(failures) > 0 {
		return "", fmt.Errorf("nornir_change: %w: no device was changed because the diff failed on %s", ErrNornirRunner, strings.Join(failures, "; "))
	}
	if shown.Len() == 0 {
		return "No change: every device already matches the candidate. Nothing was committed.", nil
	}
	diffText := scrubCredentials(shown.String(), creds)
	if len(diffText) > nornirMaxDiff {
		return "", fmt.Errorf("nornir_change: %w (%d bytes, limit %d)", ErrNornirDiffTooLarge, len(diffText), nornirMaxDiff)
	}
	targets := make([]tool.DeviceTarget, len(devs))
	for i, d := range devs {
		targets[i] = tool.DeviceTarget{Name: d.Name, Address: d.Address, Platform: d.Platform}
	}
	allow, err := approver.ApproveDeviceChange(ctx, tool.DeviceChangeRequest{Devices: targets, Mode: mode, RevertIn: revert, Diff: diffText})
	if err != nil {
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	record := nornirChangeRecord{Time: t.now().UTC(), Devices: devs, Mode: mode, RevertIn: revert, Diff: diffText, Approved: allow}
	if !allow {
		t.audit(record)
		return "", fmt.Errorf("nornir_change: %w", ErrNornirDenied)
	}
	req["action"], req["expected"], req["revert_in"] = "commit", expected, revert
	var commits struct {
		Hosts map[string]nornirHostResult `json:"hosts"`
	}
	if err := t.n.call(ctx, req, true, creds, nil, &commits); err != nil {
		record.Error = scrubCredentials(err.Error(), creds)
		t.audit(record)
		return "", fmt.Errorf("nornir_change: %w", err)
	}
	record.Results = commits.Hosts
	saved := t.audit(record)
	return scrubCredentials(renderNornirCommits(devs, commits.Hosts, revert, saved), creds), nil
}

// candidate returns the config text, mode and rollback seconds the change asks for.
func (t *nornirChangeTool) candidate(a nornirChangeArgs) (string, string, int, error) {
	text := a.Config
	if strings.TrimSpace(a.ConfigFile) != "" {
		if text != "" {
			return "", "", 0, fmt.Errorf("%w: give config or config_file, not both", ErrNornirRejected)
		}
		rel, err := t.n.h.confine(a.ConfigFile, "")
		if err != nil {
			return "", "", 0, err
		}
		b, err := os.ReadFile(filepath.Join(t.n.h.root, rel))
		if err != nil {
			return "", "", 0, err
		}
		text = string(b)
	}
	if strings.TrimSpace(text) == "" || len(text) > nornirMaxConfig {
		return "", "", 0, fmt.Errorf("%w: the candidate must be 1 to %d bytes", ErrNornirRejected, nornirMaxConfig)
	}
	mode := strings.TrimSpace(a.Mode)
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		return "", "", 0, fmt.Errorf("%w: mode %q is neither merge nor replace", ErrNornirRejected, a.Mode)
	}
	revert := nornirDefaultRevert
	if a.RevertIn != nil {
		revert = *a.RevertIn
	}
	if revert < 0 || revert > 3600 {
		return "", "", 0, fmt.Errorf("%w: revert_in must be 0 to 3600 seconds", ErrNornirRejected)
	}
	return text, mode, revert, nil
}

type nornirChangeRecord struct {
	Time     time.Time                   `json:"time"`
	Devices  []nornirDevice              `json:"devices"`
	Mode     string                      `json:"mode"`
	RevertIn int                         `json:"revert_in"`
	Diff     string                      `json:"diff"`
	Approved bool                        `json:"approved"`
	Results  map[string]nornirHostResult `json:"results,omitempty"`
	Error    string                      `json:"error,omitempty"`
}

// audit writes the change, its approval and its outcome under .sift/changes.
func (t *nornirChangeTool) audit(r nornirChangeRecord) string {
	rel := filepath.Join(".sift", "changes", "nornir-"+r.Time.Format("20060102T150405Z")+".json")
	abs := filepath.Join(t.n.h.root, rel)
	body, err := json.MarshalIndent(r, "", "  ")
	if err != nil || os.MkdirAll(filepath.Dir(abs), 0o755) != nil || os.WriteFile(abs, body, 0o600) != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

func renderNornirCommits(devs []nornirDevice, hosts map[string]nornirHostResult, revert int, saved string) string {
	var b strings.Builder
	for _, d := range devs {
		r := hosts[d.Name]
		var st struct {
			Status string `json:"status"`
			Error  string `json:"error"`
			Diff   string `json:"diff"`
		}
		switch {
		case r.Failed:
			fmt.Fprintf(&b, "%s: FAILED, %s\n", d.Name, r.Error)
			continue
		case json.Unmarshal(r.Result, &st) != nil:
			fmt.Fprintf(&b, "%s: unknown outcome\n", d.Name)
			continue
		}
		switch st.Status {
		case "confirmed":
			fmt.Fprintf(&b, "%s: committed and confirmed\n", d.Name)
		case "committed":
			fmt.Fprintf(&b, "%s: committed (no automatic rollback)\n", d.Name)
		case "unchanged":
			fmt.Fprintf(&b, "%s: already matched, nothing committed\n", d.Name)
		case "drifted":
			fmt.Fprintf(&b, "%s: NOT committed, its diff changed after approval:\n%s\n", d.Name, st.Diff)
		case "no_rollback_support":
			fmt.Fprintf(&b, "%s: NOT committed, its driver cannot roll back on a timer; retry with revert_in 0 only if the user accepts that\n", d.Name)
		case "unconfirmed":
			fmt.Fprintf(&b, "%s: committed but NOT confirmed (%s); it rolls back on its own within %d seconds\n", d.Name, st.Error, revert)
		default:
			fmt.Fprintf(&b, "%s: %s\n", d.Name, st.Status)
		}
	}
	if saved != "" {
		fmt.Fprintf(&b, "Change record: %s\n", saved)
	}
	return b.String()
}
