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
	authTargetBusy    = "target-busy"
)

const ledgerScopeCap = 25

// scanAuth names one active scanner for the shared scope check: its tool, its
// CLI noun, & the two refusals a caller tells apart.
type scanAuth struct {
	scanner, cli     string
	required, denied error
	h                scannerHost
	// fresh asks a person even when the target is already in scope.
	fresh  bool
	action string
}

// authoriseScan decides whether a scan of host may start & records the decision on the ledger
// before returning it. A decision that cannot be recorded is a refusal. A granted scan holds a
// slot against each address until the returned release is called; release is never nil.
func authoriseScan(ctx context.Context, a scanAuth, scope []string, rate int, host string, ips []net.IP, profile string) (func(), error) {
	noop := func() {}
	led := a.h.ledger()
	record := func(auth, outcome, detail string) error {
		e := LedgerEntry{Kind: LedgerAuth, Tool: a.scanner, Subject: host, Outcome: outcome, Auth: auth, Detail: detail,
			Scope: capStrings(scope, ledgerScopeCap), Addresses: addressList(ips), Agent: callerLabel(ctx)}
		applyAutomatedIdentity(ctx, &e)
		return led.append(e)
	}
	refuse := func(auth, detail string, err error) (func(), error) {
		if rerr := record(auth, "refused", detail); rerr != nil {
			return noop, rerr
		}
		return noop, err
	}
	eng := a.h.eng.get()
	scope = append(slices.Clone(scope), eng.Scope...)
	if err := eng.CheckAuthorised(); err != nil {
		return refuse(authNoEngagement, err.Error(), err)
	}
	if err := eng.CheckWindow(a.h.now()); err != nil {
		return refuse(authOutsideWindow, err.Error(), err)
	}
	limit, keys := eng.TargetCap(), targetKeys(host, ips)
	busy := func() (func(), error) {
		n := a.h.limits.running(keys)
		return refuse(authTargetBusy, fmt.Sprintf("%d of %d allowed", n, limit),
			fmt.Errorf("%w: %s already has %d, the most the user allows at once; wait for one to finish, then try again (the user can change the limit with: sift-code engagement set max_per_target N)", ErrScanTargetBusy, host, n))
	}
	// Checked before asking anyone, so a person is not asked about a scan that cannot start.
	if a.h.limits.running(keys) >= limit {
		return busy()
	}
	grant := func(auth, detail string) (func(), error) {
		release, ok := a.h.limits.acquire(keys, limit)
		if !ok {
			return busy()
		}
		if err := record(auth, "granted", detail); err != nil {
			release()
			return noop, err
		}
		return release, nil
	}
	inScope := scopeCovers(scope, host, ips)
	if inScope && !a.fresh {
		return grant(authInScope, eng.Authority())
	}
	approver, ok := tool.ActiveScanApproverFrom(ctx)
	if !ok {
		if inScope {
			return refuse(authNoApprover, "", fmt.Errorf("%w: %s is in scope, but %s needs a person to approve it & none is attached", a.required, host, a.action))
		}
		return refuse(authNoApprover, "", fmt.Errorf("%w: %s; the user can add it with: sift-code %s scope add %s", a.required, host, a.cli, host))
	}
	allow, err := approver.ApproveActiveScan(ctx, tool.ActiveScanRequest{
		Scanner: a.scanner, Target: host, Addresses: addressList(ips), Profile: profile, RateLimit: rate, Action: a.action})
	switch {
	case err != nil:
		return refuse(authDenied, "the approval could not be answered", fmt.Errorf("%w: %w", a.denied, err))
	case !allow:
		return refuse(authDenied, "the user declined", fmt.Errorf("%w: %s", a.denied, host))
	}
	return grant(authApproved, "approved by the user for "+profile+"; "+eng.Authority())
}

func capStrings(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], fmt.Sprintf("...and %d more", len(s)-n))
	}
	return s
}
