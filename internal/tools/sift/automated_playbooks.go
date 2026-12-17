package sift

import (
	"encoding/json"
	"net"
	"strings"
)

// AutomatedTargetShape is the structural target classification used to route
// optional automated-mode playbooks into the turn tail.
type AutomatedTargetShape struct {
	Web bool
}

// AutomatedTargetShapeFor derives target shape from the allowed scope and this
// run's ledger graph without treating free-form prose as a classifier.
func AutomatedTargetShapeFor(root, runID string, scope []string) AutomatedTargetShape {
	var shape AutomatedTargetShape
	for _, s := range scope {
		if looksWebTarget(s) {
			shape.Web = true
		}
	}
	if shape.Web {
		return shape
	}
	entries, _, err := ReadLedger(root)
	if err != nil || strings.TrimSpace(runID) == "" {
		return shape
	}
	for _, e := range filterAutomatedRun(entries, runID) {
		switch e.Kind {
		case LedgerStep:
			switch strings.ToLower(strings.TrimSpace(e.Tool)) {
			case "web_crawl", "sqli_check", "jwt_inspect", "nuclei_scan":
				shape.Web = true
			}
			if !shape.Web && jsonHasWebURL(e.Args) {
				shape.Web = true
			}
		case LedgerAsset:
			d, err := decodeAutomatedData(e.Data)
			if err != nil {
				if looksWebTarget(e.Subject) {
					shape.Web = true
				}
				continue
			}
			if looksWebShape(d.AssetType) || looksWebTarget(d.AssetKey) || looksWebTarget(e.Subject) {
				shape.Web = true
			}
		case LedgerObservationNegative:
			d, err := decodeAutomatedData(e.Data)
			if err != nil {
				if looksWebTarget(e.Subject) {
					shape.Web = true
				}
				continue
			}
			if d.Path != "" || d.Method != "" || looksWebTarget(d.Host) || looksWebTarget(e.Subject) {
				shape.Web = true
			}
		case LedgerCoverage:
			d, err := decodeAutomatedData(e.Data)
			if err != nil {
				continue
			}
			if looksWebShape(d.Surface) || looksWebShape(d.Vector) || looksWebShape(d.RiskArea) {
				shape.Web = true
			}
		}
	}
	return shape
}

// AutomatedSelectedPlaybooks returns the existing builtin playbooks relevant to
// this run's target shape. The host projects their bodies into the automated
// tail only; the default skill listing is never changed.
func AutomatedSelectedPlaybooks(root, runID string, scope []string) []string {
	shape := AutomatedTargetShapeFor(root, runID, scope)
	out := []string{"finding-methodology"}
	if shape.Web {
		out = append(out, "web-pentest", "web-vuln-review")
	}
	return out
}

func looksWebShape(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return false
	}
	for _, token := range []string{"web", "http", "url", "uri", "domain", "subdomain", "endpoint", "page", "api", "path", "vector"} {
		if strings.Contains(s, token) {
			return true
		}
	}
	return false
}

func looksWebTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "www.") {
		return true
	}
	if strings.Contains(s, "/") && !strings.ContainsAny(s, " \t") {
		return true
	}
	host := strings.TrimSuffix(s, ".")
	if strings.Contains(host, ".") {
		first := host
		if i := strings.IndexAny(host, ":/"); i >= 0 {
			first = host[:i]
		}
		if first != "" && net.ParseIP(first) == nil && strings.Contains(first, ".") {
			return true
		}
	}
	return false
}

func jsonHasWebURL(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return false
	}
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "url", "uri", "endpoint", "path":
			if looksWebTarget(s) || strings.HasPrefix(s, "/") {
				return true
			}
		case "target", "host":
			if looksWebTarget(s) {
				return true
			}
		}
	}
	return false
}
