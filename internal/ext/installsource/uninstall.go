package installsource

import (
	"context"
	"strings"
)

func (t *Tool) executeUninstall(req request) (string, error) {
	actions := []action{}
	scopes := t.uninstallSearchScopes(req)
	for _, scope := range scopes {
		actions = t.uninstallActionsForScope(req.Name, scope)
		if len(actions) > 0 {
			break
		}
	}

	scope := commonActionScope(actions)
	if len(actions) == 0 {
		if len(scopes) == 1 {
			scope = scopes[0]
		} else {
			scope = strings.Join(scopes, "/")
		}
		return marshalJSON(response{
			OK:      false,
			Status:  "blocked",
			Op:      req.Op,
			Applied: false,
			Source:  req.Source,
			Name:    req.Name,
			Scope:   scope,
			Next:    "No installed skill or MCP server matched that name in the chosen scope.",
		}), nil
	}

	hasPlugin := false
	for _, a := range actions {
		if a.Kind == "plugin" {
			hasPlugin = true
			break
		}
	}
	if hasPlugin && t.requireRemovalPlan {
		planID := computePlanID(req, actions)
		if strings.TrimSpace(req.PlanID) == "" {
			for i := range actions {
				actions[i].Status = "planned"
			}
			t.cachePlan(planID, buildApprovalPreview(req, actions, contentDigest(actions)))
			return marshalJSON(response{
				OK:      true,
				Status:  "planned",
				Op:      req.Op,
				Applied: false,
				Source:  req.Source,
				Name:    req.Name,
				Kind:    summarizeKind(actions),
				Kinds:   kindCounts(actions),
				Scope:   scope,
				PlanID:  planID,
				Actions: publicActions(actions),
				Next:    "Review the removal plan, then call install_source again with op=uninstall and this planId to remove it.",
			}), nil
		}
		if req.PlanID != planID {
			return "", newErr(ErrApprovalDenied, "planId mismatch (got %s, expected %s); re-plan and re-approve", req.PlanID, planID)
		}
	}

	// Uninstall is destructive but symmetric with a previously approved
	// install, so we apply directly. Each action is independent.
	ok := true
	anySucceeded := false
	for i := range actions {
		if err := t.apply(context.Background(), req, &actions[i]); err != nil {
			ok = false
			actions[i].Status = "failed"
			actions[i].failure = err
			actions[i].Next = "Inspect the error, then retry op=uninstall."
			continue
		}
		actions[i].Status = "done"
		anySucceeded = true
	}
	t.auditActions(context.Background(), req.Op, actions)
	status := "done"
	if !ok {
		status = "partial"
		if !anySucceeded {
			status = "failed"
		}
	}
	return marshalJSON(response{
		OK:      ok,
		Status:  status,
		Op:      req.Op,
		Applied: true,
		Source:  req.Source,
		Name:    req.Name,
		Kind:    summarizeKind(actions),
		Kinds:   kindCounts(actions),
		Scope:   scope,
		Actions: publicActions(actions),
		Next:    "Removed.",
	}), nil
}
