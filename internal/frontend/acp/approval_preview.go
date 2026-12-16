package acp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// approvalPreviewText renders the tool's structured approval facts as ACP
// permission content, so an editor client shows the same inventory the TUI does.
func approvalPreviewText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var preview struct {
		Title string `json:"title"`
		Rows  []struct {
			Label string `json:"label"`
			Value string `json:"value"`
		} `json:"rows"`
		HighRisk []string `json:"highRisk"`
	}
	if json.Unmarshal(raw, &preview) != nil {
		return ""
	}
	var b strings.Builder
	if preview.Title != "" {
		b.WriteString(preview.Title)
	}
	for _, row := range preview.Rows {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s: %s", strings.TrimSpace(row.Label), strings.TrimSpace(row.Value))
	}
	if len(preview.HighRisk) > 0 {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("High-risk actions:")
		for _, item := range preview.HighRisk {
			b.WriteString("\n- ")
			b.WriteString(item)
		}
	}
	return b.String()
}
