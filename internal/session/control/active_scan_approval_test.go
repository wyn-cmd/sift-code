package control

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/tool"
)

func askScan(c *Controller, target string) chan paidAnswer {
	done := make(chan paidAnswer, 1)
	go func() {
		allow, err := activeScanApprover{c}.ApproveActiveScan(context.Background(), tool.ActiveScanRequest{
			Scanner: "nuclei_scan", Target: target, Addresses: []string{"192.0.2.10"}, Profile: "quick", RateLimit: 50})
		done <- paidAnswer{allow, err}
	}()
	return done
}

// Sending traffic to a live target is the user's call: YOLO answers nothing, the
// card names the target, what it resolved to and the profile, and a session
// grant covers that target and no other.
func TestActiveScanApprovalWaitsForAPersonEvenInYolo(t *testing.T) {
	c, requests := paidSearchController(t)
	c.SetToolApprovalMode(ToolApprovalYolo)
	done := askScan(c, "Staging.Example.com")
	a := nextApproval(t, requests)
	if a.Tool != ActiveScanApprovalTool || a.Subject != "nuclei_scan:staging.example.com" || !a.Fresh || !a.AllowsSession || !a.AllowsPersist {
		t.Fatalf("approval = %+v", a)
	}
	for _, want := range []string{"staging.example.com", "192.0.2.10", "quick", "50"} {
		if !strings.Contains(a.Reason, want) {
			t.Errorf("the card does not show %q: %q", want, a.Reason)
		}
	}
	select {
	case got := <-done:
		t.Fatalf("YOLO answered a scan approval: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	c.Approve(a.ID, true, true, false)
	if got := <-done; got.err != nil || !got.allow {
		t.Fatalf("approved = %+v", got)
	}
	if got := <-askScan(c, "staging.example.com"); !got.allow {
		t.Fatal("the session grant did not cover its target")
	}
	other := askScan(c, "prod.example.com")
	b := nextApproval(t, requests)
	if b.Subject != "nuclei_scan:prod.example.com" {
		t.Fatalf("subject = %q", b.Subject)
	}
	c.Approve(b.ID, false, false, false)
	if got := <-other; got.allow {
		t.Fatal("a declined target was scanned")
	}
}

// "Always allow" puts the target in the user's scope, so the next session does not ask.
func TestActiveScanAlwaysAllowAddsTheTargetToScope(t *testing.T) {
	c, requests := paidSearchController(t)
	done := askScan(c, "10.20.0.5")
	c.Approve(nextApproval(t, requests).ID, true, false, true)
	if got := <-done; !got.allow {
		t.Fatal("always allow was refused")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(config.LoadForEdit(config.UserConfigPath()).Sift.Nuclei.Scope, "10.20.0.5") {
		if time.Now().After(deadline) {
			raw, _ := os.ReadFile(config.UserConfigPath())
			t.Fatalf("the user config does not record the target:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
