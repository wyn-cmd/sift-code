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
	if p.c.approval.preApprovedForDecision(ActiveScanApprovalTool, subject, nil, true) {
		return true, nil
	}
	args, _ := json.Marshal(req)
	reply, err := p.c.requestApprovalDecision(ctx, approvalRequest{tool: ActiveScanApprovalTool, subject: subject, args: args,
		reason: fmt.Sprintf(i18n.M.ActiveScanReasonFmt, req.Scanner, target, strings.Join(req.Addresses, ", "), req.Profile, req.RateLimit), fresh: true})
	if err != nil || !reply.allow {
		return false, err
	}
	if reply.session || reply.persist {
		p.c.approval.grantSession(ActiveScanApprovalTool, subject)
	}
	if reply.persist {
		p.c.emitRememberResult(rememberScanTarget(req.Scanner, target))
	}
	return true, nil
}

// rememberScanTarget adds target to the scanner's user-only scope list.
func rememberScanTarget(scanner, target string) RememberResult {
	rule := "sift." + strings.TrimSuffix(scanner, "_scan") + ".scope += " + target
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
