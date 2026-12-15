package sift

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

var sarifLevel = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

var sarifSecuritySeverity = map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}

// buildSARIF is the SARIF 2.1.0 document for findings already validated by prepare.
func buildSARIF(fs []reportFinding) map[string]any {
	rules := map[string]map[string]any{}
	var ids []string
	results := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		if _, ok := rules[f.ruleID]; !ok {
			ids = append(ids, f.ruleID)
			rule := map[string]any{
				"id": f.ruleID, "name": f.Title, "shortDescription": map[string]any{"text": f.Title},
				"defaultConfiguration": map[string]any{"level": sarifLevel[f.Severity]},
				"properties":           map[string]any{"tags": append([]string{"security"}, ruleTags(f)...), "security-severity": sarifSecuritySeverity[f.Severity]},
			}
			if f.Remediation != "" {
				rule["help"] = map[string]any{"text": f.Remediation}
			}
			rules[f.ruleID] = rule
		}
		props := map[string]any{"severity": f.Severity}
		if f.Confidence != "" {
			props["confidence"] = f.Confidence
		}
		if len(f.CWE) > 0 {
			props["cwe"] = f.CWE
		}
		if len(f.Attack) > 0 {
			props["attack"] = f.Attack
		}
		if len(f.hashes) > 0 {
			ev := make([]map[string]string, len(f.hashes))
			for i, h := range f.hashes {
				ev[i] = map[string]string{"path": h.Path, "sha256": h.SHA256}
			}
			props["evidence"] = ev
		}
		text := f.Title
		if f.Description != "" {
			text += ": " + f.Description
		}
		fp := sha256.Sum256([]byte(f.ruleID + "\x00" + f.location))
		result := map[string]any{
			"ruleId": f.ruleID, "level": sarifLevel[f.Severity], "message": map[string]any{"text": text},
			"partialFingerprints": map[string]any{"siftFinding/v1": hex.EncodeToString(fp[:16])},
			"properties":          props,
		}
		if loc := sarifLocation(f); loc != nil {
			result["locations"] = []any{loc}
		}
		results = append(results, result)
	}
	sort.Strings(ids)
	ruleList := make([]map[string]any, len(ids))
	for i, id := range ids {
		ruleList[i] = rules[id]
	}
	return map[string]any{
		"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "sift-code", "informationUri": "https://github.com/wyn-cmd/sift-code", "rules": ruleList}},
			"results": results,
		}},
	}
}

func ruleTags(f reportFinding) []string {
	var tags []string
	for _, c := range f.CWE {
		tags = append(tags, "external/cwe/"+strings.ToLower(c))
	}
	for _, a := range f.Attack {
		tags = append(tags, "attack/"+strings.ToLower(a))
	}
	return tags
}

func sarifLocation(f reportFinding) map[string]any {
	switch {
	case f.File != "":
		region := map[string]any{}
		if f.Line > 0 {
			region["startLine"] = f.Line
		}
		phys := map[string]any{"artifactLocation": map[string]any{"uri": f.File}}
		if len(region) > 0 {
			phys["region"] = region
		}
		return map[string]any{"physicalLocation": phys}
	case f.location != "":
		return map[string]any{"logicalLocations": []any{map[string]any{"name": f.location, "kind": "resource"}}}
	}
	return nil
}

func renderReportMarkdown(a reportArgs, at time.Time) string {
	var b strings.Builder
	title := strings.TrimSpace(a.Name)
	if title == "" {
		title = "Findings report"
	}
	fmt.Fprintf(&b, "# %s\n\nGenerated %s by sift-code. Findings are as reported by the assessing agent; the tool validated their shape & hashed their evidence, it did not re-test them.\n\n", mdLine(title), at.Format("2006-01-02 15:04 UTC"))
	if a.Scope != "" {
		fmt.Fprintf(&b, "**Scope:** %s\n\n", mdLine(a.Scope))
	}
	counts := map[string]int{}
	for _, f := range a.Findings {
		counts[f.Severity]++
	}
	b.WriteString("| Severity | Findings |\n| --- | --- |\n")
	for _, s := range reportSeverities {
		if counts[s] > 0 {
			fmt.Fprintf(&b, "| %s | %d |\n", s, counts[s])
		}
	}
	for i, f := range a.Findings {
		fmt.Fprintf(&b, "\n## %d. [%s] %s\n\n", i+1, f.Severity, mdLine(f.Title))
		if f.location != "" {
			fmt.Fprintf(&b, "- Location: %s\n", mdLine(f.location))
		}
		if f.Confidence != "" {
			fmt.Fprintf(&b, "- Confidence: %s\n", f.Confidence)
		}
		if len(f.CWE) > 0 {
			fmt.Fprintf(&b, "- CWE: %s\n", strings.Join(f.CWE, ", "))
		}
		if len(f.Attack) > 0 {
			fmt.Fprintf(&b, "- ATT&CK: %s\n", strings.Join(f.Attack, ", "))
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "\n%s\n", f.Description)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "\n**Remediation:** %s\n", f.Remediation)
		}
		for _, h := range f.hashes {
			fmt.Fprintf(&b, "\n- Evidence `%s` sha256 `%s`", h.Path, h.SHA256)
		}
		if len(f.hashes) > 0 {
			b.WriteString("\n")
		}
	}
	if a.NotTested != "" {
		fmt.Fprintf(&b, "\n## Not tested\n\n%s\n", a.NotTested)
	}
	return b.String()
}

// mdLine keeps model-supplied text to one line so it cannot open a new heading or table row.
func mdLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
