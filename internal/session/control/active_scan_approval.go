package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/permission"
)

// ActiveScanApprovalTool is the internal Tool name used to ask whether a scanner
// may reach a target outside its own [sift.<scanner>] scope; the subject is
// "<scanner>:<target>", so a grant for one scanner never covers another.
const ActiveScanApprovalTool = permission.ActiveScan

// activeScanApprover asks before a scanner sends traffic to a target the user has
// not put in scope. No approval mode answers it; a person may allow it once, for
// the session, or always, which adds the target to the user's scope.
type activeScanApprover struct{ c *Controller }

func (p activeScanApprover) ApproveActiveScan(ctx context.Context, req tool.ActiveScanRequest) (bool, error) {
	target := strings.ToLower(strings.TrimSpace(req.Target))
	subject := req.Scanner + ":" + target
	if p.c.automatedActive() && !p.c.automatedTargetInScope(req.Scanner, target, req.Addresses) {
		return false, p.c.automatedStopOutOfScope(req.Scanner, target)
	}
	if p.c.automatedActive() {
		p.c.automation.setScopeDecision(req.Scanner, target, "in-scope-fresh-approval")
	}
	if p.c.approval.preApprovedForDecision(ActiveScanApprovalTool, subject, nil, true) {
		return true, nil
	}
	args, _ := json.Marshal(req)
	reply, err := p.c.requestApprovalDecision(ctx, approvalRequest{tool: ActiveScanApprovalTool, subject: subject, args: args, reason: scanReason(req, target), fresh: true})
	if err != nil || !reply.allow {
		if p.c.automatedActive() {
			p.c.automation.setScopeDecision(req.Scanner, target, "denied")
		}
		return false, err
	}
	if reply.session || reply.persist {
		p.c.approval.grantSession(ActiveScanApprovalTool, subject)
	}
	if reply.persist {
		p.c.emitRememberResult(rememberScanTarget(req.Scanner, target))
	}
	if p.c.automatedActive() {
		p.c.automation.setScopeDecision(req.Scanner, target, "approved")
	}
	return true, nil
}

// scanReason words the card from the request's shape: a scan that names no address & no
// rate (an account audit) must not read as "0 requests per second" to a person.
func scanReason(req tool.ActiveScanRequest, target string) string {
	if len(req.Addresses) == 0 && req.RateLimit == 0 && req.Action == "" {
		return fmt.Sprintf(i18n.M.ActiveScanAccountReasonFmt, req.Scanner, target, req.Profile)
	}
	format := i18n.M.ActiveScanReasonFmt
	if req.Action != "" {
		format = i18n.M.ActiveScanActionReasonFmt
	}
	return fmt.Sprintf(format, req.Scanner, target, strings.Join(req.Addresses, ", "), orProfile(req.Profile, req.Action), req.RateLimit)
}

func orProfile(profile, action string) string {
	if action != "" {
		return action
	}
	return profile
}

// rememberScanTarget adds target to the scanner's user-only scope list.
func rememberScanTarget(scanner, target string) RememberResult {
	key := config.ScanScopeKey(scanner)
	if key == "" {
		key = scanner + " scope"
	}
	rule := key + " += " + target
	if target == "" {
		return RememberResult{Rule: rule, Err: errors.New("no target to add")}
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	scope := cfg.Sift.ScanScope(scanner)
	if scope == nil {
		return RememberResult{Rule: rule, Path: path, Err: fmt.Errorf("%s has no scan scope", scanner)}
	}
	if slices.Contains(*scope, target) {
		return RememberResult{Rule: rule, Path: path, CoveredBy: target}
	}
	*scope = append(slices.Clone(*scope), target)
	if err := cfg.SaveTo(path); err != nil {
		return RememberResult{Rule: rule, Path: path, Err: err}
	}
	return RememberResult{Rule: rule, Path: path, Saved: true}
}
