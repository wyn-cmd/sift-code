package acp

import (
	"encoding/json"
	"strings"
)

// planEntriesFromTodoArgs maps a todo_write argument payload onto ACP plan
// entries. Phase items (level 0) rank high, sub-steps medium; unknown statuses
// degrade to pending so a malformed item cannot poison the whole update.
func planEntriesFromTodoArgs(rawArgs string) ([]PlanEntry, bool) {
	var p struct {
		Todos []struct {
			Content string `json:"content"`
			Status  string `json:"status"`
			Level   int    `json:"level"`
		} `json:"todos"`
	}
	if json.Unmarshal([]byte(rawArgs), &p) != nil || len(p.Todos) == 0 {
		return nil, false
	}
	entries := make([]PlanEntry, 0, len(p.Todos))
	for _, t := range p.Todos {
		if strings.TrimSpace(t.Content) == "" {
			continue
		}
		status := t.Status
		switch status {
		case "pending", "in_progress", "completed":
		default:
			status = "pending"
		}
		priority := "medium"
		if t.Level == 0 {
			priority = "high"
		}
		entries = append(entries, PlanEntry{Content: t.Content, Priority: priority, Status: status})
	}
	if len(entries) == 0 {
		return nil, false
	}
	return entries, true
}
