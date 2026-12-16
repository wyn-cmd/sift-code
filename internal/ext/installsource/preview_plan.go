package installsource

import (
	"encoding/json"
	"fmt"
	"strings"

	"reasonix/internal/contract/tool"
)

const maxCachedPlans = 32

func (t *Tool) cachePlan(planID string, preview *tool.ApprovalPreview) {
	if t == nil || planID == "" || preview == nil {
		return
	}
	t.planMu.Lock()
	defer t.planMu.Unlock()
	if t.plans == nil {
		t.plans = map[string]*tool.ApprovalPreview{}
	}
	if _, ok := t.plans[planID]; !ok {
		t.planOrder = append(t.planOrder, planID)
		if len(t.planOrder) > maxCachedPlans {
			delete(t.plans, t.planOrder[0])
			t.planOrder = t.planOrder[1:]
		}
	}
	t.plans[planID] = preview
}

// ApprovalPreview returns the facts of the plan the call names, so the
// approval card shows name, version, source, digests, inventory, and each
// high-risk action rather than only the ticket hash.
func (t *Tool) ApprovalPreview(args json.RawMessage) *tool.ApprovalPreview {
	var req struct {
		PlanID string `json:"planId"`
	}
	if json.Unmarshal(args, &req) != nil || strings.TrimSpace(req.PlanID) == "" {
		return nil
	}
	t.planMu.Lock()
	defer t.planMu.Unlock()
	preview := t.plans[req.PlanID]
	if preview == nil {
		return nil
	}
	copyPreview := *preview
	copyPreview.Rows = append([]tool.ApprovalPreviewRow(nil), preview.Rows...)
	copyPreview.HighRisk = append([]string(nil), preview.HighRisk...)
	return &copyPreview
}

func buildApprovalPreview(req request, actions []action, digest string) *tool.ApprovalPreview {
	public := publicActions(actions)
	out := &tool.ApprovalPreview{}
	title := "Install"
	if req.Op == "uninstall" {
		title = "Remove"
	} else if req.Replace {
		title = "Update or install"
	}
	if len(public) == 1 && public[0].Kind == "plugin" {
		out.Title = fmt.Sprintf("%s plugin package %s", title, public[0].Name)
	} else if len(public) == 1 {
		out.Title = fmt.Sprintf("%s %s %s", title, public[0].Kind, public[0].Name)
	} else {
		out.Title = fmt.Sprintf("%s %d capabilities", title, len(public))
	}
	add := func(label, value string) {
		value = strings.TrimSpace(value)
		if value != "" {
			out.Rows = append(out.Rows, tool.ApprovalPreviewRow{Label: label, Value: value})
		}
	}
	if req.Source != "" {
		add("Source", req.Source)
	}
	if len(public) == 1 {
		a := public[0]
		if a.Kind == "plugin" {
			add("Name", a.Name)
			add("Version", a.Version)
			if a.PreviousVersion != "" || a.PreviousDigest != "" {
				add("Previous version", firstNonEmpty(a.PreviousVersion, "unknown"))
				add("Previous digest", firstNonEmpty(a.PreviousDigest, "unknown"))
			}
			add("Content digest", digest)
			if a.PackageDigest != "" {
				add("Package digest", a.PackageDigest)
			}
			add("Scope", firstNonEmpty(a.Scope, "global"))
			add("Manifest", a.ManifestKind)
			skillNames := firstNames(a.SkillNames, a.Skills)
			add("Skills", countNames(a.SkillCount, skillNames))
			add("Agents", countNames(a.AgentCount, a.Agents))
			add("Commands", countNames(a.CommandCount, firstNames(a.CommandNames, a.Commands)))
			if a.HookCount > 0 {
				add("Hooks", fmt.Sprintf("%d", a.HookCount))
			}
			if len(a.MCPServers) > 0 || a.ToolCount > 0 {
				add("MCP servers", countNames(a.ToolCount, a.MCPServers))
			}
			if a.PromptCount > 0 {
				add("Prompts", fmt.Sprintf("%d", a.PromptCount))
			}
			if a.ThemeCount > 0 {
				add("Themes", fmt.Sprintf("%d", a.ThemeCount))
			}
			if a.Runtime != nil {
				add("Runtime", strings.TrimSpace(a.Runtime.Command+" "+strings.Join(a.Runtime.Args, " ")))
			}
			for _, issue := range a.SkippedCapabilities {
				add("Unsupported", issue.Capability+" "+issue.Path)
			}
		} else {
			add("Name", a.Name)
			add("Kind", a.Kind)
			add("Action", a.Action)
			add("Source", a.Source)
			add("Target", a.Target)
			add("Scope", a.Scope)
			add("Content digest", digest)
		}
		add("Risk", string(a.RiskLevel))
		if len(a.RiskReasons) > 0 {
			add("Risks", strings.Join(a.RiskReasons, "; "))
		}
		if len(a.Warnings) > 0 {
			add("Warnings", strings.Join(a.Warnings, "; "))
		}
		if a.RiskLevel == RiskHigh {
			out.HighRisk = append(out.HighRisk, a.RiskReasons...)
		}
	} else {
		add("Actions", fmt.Sprintf("%d", len(public)))
		if digest != "" {
			add("Content digest", digest)
		}
		for _, a := range public {
			add(a.Kind+" "+a.Name, a.Action+" ("+string(a.RiskLevel)+")")
			if a.RiskLevel == RiskHigh {
				out.HighRisk = append(out.HighRisk, a.Name+": "+strings.Join(a.RiskReasons, "; "))
			}
		}
	}
	return out
}

func firstNames(primary, fallback []string) []string {
	if len(primary) > 0 {
		return primary
	}
	return fallback
}

func countNames(count int, names []string) string {
	if len(names) > 0 {
		return fmt.Sprintf("%d (%s)", count, strings.Join(names, ", "))
	}
	if count > 0 {
		return fmt.Sprintf("%d", count)
	}
	return ""
}
