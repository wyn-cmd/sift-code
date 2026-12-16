package control

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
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

// An account audit names no address & no rate, so its card must not claim traffic at "0
// requests per second" to "()".
func TestActiveScanCardForAnAccountAuditNamesNoAddressOrRate(t *testing.T) {
	c, requests := paidSearchController(t)
	done := make(chan paidAnswer, 1)
	go func() {
		allow, err := activeScanApprover{c}.ApproveActiveScan(context.Background(), tool.ActiveScanRequest{Scanner: "prowler_scan", Target: "aws:123456789012", Profile: "aws-api-reads"})
		done <- paidAnswer{allow, err}
	}()
	a := nextApproval(t, requests)
	for _, want := range []string{"prowler_scan", "aws:123456789012", "aws-api-reads", "audit"} {
		if !strings.Contains(a.Reason, want) {
			t.Errorf("the card does not show %q: %q", want, a.Reason)
		}
	}
	for _, bad := range []string{"requests per second", "()", " 0 "} {
		if strings.Contains(a.Reason, bad) {
			t.Errorf("the card carries %q for a scan with no address or rate: %q", bad, a.Reason)
		}
	}
	c.Approve(a.ID, false, false, false)
	if got := <-done; got.allow {
		t.Fatal("a declined audit ran")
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

func askWebCrawlScan(c *Controller, target string) chan paidAnswer {
	done := make(chan paidAnswer, 1)
	go func() {
		allow, err := activeScanApprover{c}.ApproveActiveScan(context.Background(), tool.ActiveScanRequest{
			Scanner: "web_crawl", Target: target, Addresses: []string{"192.0.2.20"}, Profile: "owasp-baseline", RateLimit: 10})
		done <- paidAnswer{allow, err}
	}()
	return done
}

// web_crawl's own scope list ([sift.zap] scope) is a different section than
// nuclei_scan's or sqli_check's, so this is its own regression test, not
// coverage already implied by TestActiveScanAlwaysAllowAddsTheTargetToScope.
func TestActiveScanAlwaysAllowAddsTheTargetToWebCrawlScope(t *testing.T) {
	c, requests := paidSearchController(t)
	done := askWebCrawlScan(c, "10.60.0.9")
	c.Approve(nextApproval(t, requests).ID, true, false, true)
	if got := <-done; !got.allow {
		t.Fatal("always allow was refused")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(config.LoadForEdit(config.UserConfigPath()).Sift.Zap.Scope, "10.60.0.9") {
		if time.Now().After(deadline) {
			raw, _ := os.ReadFile(config.UserConfigPath())
			t.Fatalf("the user config does not record the target:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestActiveScanAlwaysAllowAddsTheTargetToNetProbeScope(t *testing.T) {
	c, requests := paidSearchController(t)
	done := make(chan paidAnswer, 1)
	go func() {
		allow, err := activeScanApprover{c}.ApproveActiveScan(context.Background(), tool.ActiveScanRequest{
			Scanner: "net_probe", Target: "10.70.0.4", Addresses: []string{"192.0.2.30"}, Profile: "tls-handshakes", RateLimit: 10})
		done <- paidAnswer{allow, err}
	}()
	c.Approve(nextApproval(t, requests).ID, true, false, true)
	if got := <-done; !got.allow {
		t.Fatal("always allow was refused")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.Scope, "10.70.0.4") {
		if time.Now().After(deadline) {
			raw, _ := os.ReadFile(config.UserConfigPath())
			t.Fatalf("the user config does not record the target:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRememberScanTargetNamesTheRealSettingKey(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	for scanner, want := range map[string]string{
		"nuclei_scan": "sift.nuclei.scope += a.example", "nmap_scan": "sift.nmap.scope += a.example", "sqli_check": "sift.sqli.scope += a.example",
		"web_crawl": "sift.zap.scope += a.example", "net_probe": "sift.netprobe.scope += a.example",
	} {
		if got := rememberScanTarget(scanner, "a.example"); got.Rule != want || !got.Saved {
			t.Errorf("%s: rule %q saved=%v, want %q", scanner, got.Rule, got.Saved, want)
		}
	}
}
