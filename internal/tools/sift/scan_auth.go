package sift

import (
	"context"
	"fmt"
	"net"
	"slices"

	"reasonix/internal/contract/tool"
)

// Authorisation outcomes recorded on a ledger auth entry.
const (
	authInScope       = "scope"
	authApproved      = "approved"
	authDenied        = "denied"
	authNoApprover    = "no-approver"
	authOutsideWindow = "outside-window"
	authNoEngagement  = "no-engagement"
)

const ledgerScopeCap = 25

// scanAuth names one active scanner for the shared scope check: its tool, its
// CLI noun, & the two refusals a caller tells apart.
type scanAuth struct {
	scanner, cli     string
	required, denied error
	h                scannerHost
}

// authoriseScan decides whether a scan of host may start & records the decision
// on the ledger before returning it. A decision that cannot be recorded is a refusal.
func authoriseScan(ctx context.Context, a scanAuth, scope []string, rate int, host string, ips []net.IP, profile string) error {
	led := a.h.ledger()
	record := func(auth, outcome, detail string) error {
		return led.append(LedgerEntry{Kind: LedgerAuth, Tool: a.scanner, Subject: host, Outcome: outcome, Auth: auth, Detail: detail,
			Scope: capStrings(scope, ledgerScopeCap), Addresses: addressList(ips)})
	}
	eng := a.h.eng.get()
	scope = append(slices.Clone(scope), eng.Scope...)
	if err := eng.CheckAuthorised(); err != nil {
		if rerr := record(authNoEngagement, "refused", err.Error()); rerr != nil {
			return rerr
		}
		return err
	}
	if err := eng.CheckWindow(a.h.now()); err != nil {
		if rerr := record(authOutsideWindow, "refused", err.Error()); rerr != nil {
			return rerr
		}
		return err
	}
	if scopeCovers(scope, host, ips) {
		return record(authInScope, "granted", eng.Authority())
	}
	approver, ok := tool.ActiveScanApproverFrom(ctx)
	if !ok {
		if rerr := record(authNoApprover, "refused", ""); rerr != nil {
			return rerr
		}
		return fmt.Errorf("%w: %s; the user can add it with: sift-code %s scope add %s", a.required, host, a.cli, host)
	}
	allow, err := approver.ApproveActiveScan(ctx, tool.ActiveScanRequest{
		Scanner: a.scanner, Target: host, Addresses: addressList(ips), Profile: profile, RateLimit: rate})
	switch {
	case err != nil:
		if rerr := record(authDenied, "refused", "the approval could not be answered"); rerr != nil {
			return rerr
		}
		return fmt.Errorf("%w: %w", a.denied, err)
	case !allow:
		if rerr := record(authDenied, "refused", "the user declined"); rerr != nil {
			return rerr
		}
		return fmt.Errorf("%w: %s", a.denied, host)
	}
	return record(authApproved, "granted", "approved by the user for "+profile+"; "+eng.Authority())
}

func capStrings(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], fmt.Sprintf("...and %d more", len(s)-n))
	}
	return s
}
