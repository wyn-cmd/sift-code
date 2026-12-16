package sift

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

var testAuthority = EngagementEndpoint{Settings: func() EngagementSettings {
	return EngagementSettings{Reference: "TEST-1", AuthorisedBy: "Test Owner"}
}}

// authoriseOnce is authoriseScan for a test that only needs the decision, so it frees its slot at once.
func authoriseOnce(ctx context.Context, a scanAuth, scope []string, rate int, host string, ips []net.IP, profile string) error {
	release, err := authoriseScan(ctx, a, scope, rate, host, ips, profile)
	release()
	return err
}

func gateAuth(root string, eng EngagementSettings) scanAuth {
	return authFor(root, eng, time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
}

var gateIP = []net.IP{net.ParseIP("10.20.0.5")}

func TestScanIsRefusedWithoutRecordedAuthorisationBeforeAnyApproval(t *testing.T) {
	for name, eng := range map[string]EngagementSettings{
		"nothing recorded":       {},
		"reference only":         {Reference: "SOW-1"},
		"signatory only":         {AuthorisedBy: "A. Client"},
		"blank after trimming":   {Reference: "  ", AuthorisedBy: "\t"},
		"scope without a record": {Scope: []string{"10.20.0.0/24"}},
	} {
		t.Run(name, func(t *testing.T) {
			root := workspace(t)
			approver := &fixedApprover{allow: true}
			ctx := tool.WithActiveScanApprover(context.Background(), approver)
			err := authoriseOnce(ctx, gateAuth(root, eng), []string{"10.20.0.0/24"}, 20, "10.20.0.5", gateIP, "web")
			if !errors.Is(err, ErrNoEngagementAuthorisation) {
				t.Fatalf("err = %v, want ErrNoEngagementAuthorisation", err)
			}
			if approver.asked != 0 {
				t.Fatal("the user was asked about a scan that has no recorded authorisation")
			}
			if e := lastAuth(t, root); e.Auth != authNoEngagement || e.Outcome != "refused" {
				t.Fatalf("recorded %+v, want a no-engagement refusal", e)
			}
		})
	}
}

func TestSelfOwnedStandsInForAReferenceButDoesNotWidenScope(t *testing.T) {
	root := workspace(t)
	eng := EngagementSettings{SelfOwned: true}
	if err := authoriseOnce(context.Background(), gateAuth(root, eng), []string{"10.20.0.0/24"}, 20, "10.20.0.5", gateIP, "web"); err != nil {
		t.Fatalf("in-scope self-owned scan refused: %v", err)
	}
	if e := lastAuth(t, root); e.Detail == "" || e.Auth != authInScope {
		t.Fatalf("the ledger does not say the authority is self-owned: %+v", e)
	}
	err := authoriseOnce(context.Background(), gateAuth(root, eng), nil, 20, "10.20.0.5", gateIP, "web")
	if !errors.Is(err, ErrNucleiApprovalRequired) {
		t.Fatalf("out-of-scope self-owned scan with nobody to ask: err = %v, want ErrNucleiApprovalRequired", err)
	}
	approver := &fixedApprover{}
	ctx := tool.WithActiveScanApprover(context.Background(), approver)
	if err := authoriseOnce(ctx, gateAuth(root, eng), nil, 20, "10.20.0.5", gateIP, "web"); !errors.Is(err, ErrNucleiDenied) || approver.asked != 1 {
		t.Fatalf("out-of-scope self-owned scan must still be put to the user: err = %v, asked = %d", err, approver.asked)
	}
}

func TestSharedScopeCoversEveryScannerWithoutItsOwnList(t *testing.T) {
	eng := EngagementSettings{Reference: "SOW-1", AuthorisedBy: "A. Client", Scope: []string{"10.20.0.0/24"}}
	for _, scanner := range []scanAuth{
		{scanner: "nuclei_scan", cli: "nuclei", required: ErrNucleiApprovalRequired, denied: ErrNucleiDenied},
		{scanner: "nmap_scan", cli: "nmap", required: ErrNmapApprovalRequired, denied: ErrNmapDenied},
	} {
		t.Run(scanner.scanner, func(t *testing.T) {
			root := workspace(t)
			a := gateAuth(root, eng)
			scanner.h = a.h
			if err := authoriseOnce(context.Background(), scanner, nil, 20, "10.20.0.5", gateIP, "web"); err != nil {
				t.Fatalf("a target in the shared scope was refused with no approver: %v", err)
			}
			if e := lastAuth(t, root); e.Auth != authInScope || len(e.Scope) != 1 {
				t.Fatalf("recorded %+v, want an in-scope grant naming the shared scope", e)
			}
			outside := []net.IP{net.ParseIP("10.99.0.5")}
			if err := authoriseOnce(context.Background(), scanner, nil, 20, "10.99.0.5", outside, "web"); !errors.Is(err, scanner.required) {
				t.Fatalf("a target outside every scope: err = %v, want the approval-required refusal", err)
			}
		})
	}
}
