package sift

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// webCrawlFinding is one ZAP alert, normalised regardless of which backend produced it.
type webCrawlFinding struct {
	Name       string
	RiskCode   int
	Confidence string
	Desc       string
	Solution   string
	CWE        string
	WASC       string
	URIs       []string
	Count      int
}

// zapReport is the shape of zap-baseline.py / zap-full-scan.py's -J report.
type zapReport struct {
	Site []struct {
		Alerts []struct {
			Name       string `json:"name"`
			RiskCode   string `json:"riskcode"`
			Confidence string `json:"riskdesc"`
			Desc       string `json:"desc"`
			Solution   string `json:"solution"`
			CWEID      string `json:"cweid"`
			WASCID     string `json:"wascid"`
			Count      string `json:"count"`
			Instances  []struct {
				URI string `json:"uri"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// parseZapReport reads a ZAP baseline/full-scan JSON report. Findings are kept
// even when a field is malformed; a report nobody can parse is the caller's own error.
func parseZapReport(raw []byte) ([]webCrawlFinding, error) {
	var report zapReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("%w: ZAP report: %w", ErrScannerOutput, err)
	}
	var out []webCrawlFinding
	for _, site := range report.Site {
		for _, a := range site.Alerts {
			f := webCrawlFinding{
				Name:       a.Name,
				RiskCode:   atoiOr(a.RiskCode, 0),
				Confidence: firstWord(a.Confidence),
				Desc:       strings.TrimSpace(a.Desc),
				Solution:   strings.TrimSpace(a.Solution),
				CWE:        a.CWEID,
				WASC:       a.WASCID,
				Count:      atoiOr(a.Count, len(a.Instances)),
			}
			for _, inst := range a.Instances {
				if inst.URI != "" {
					f.URIs = append(f.URIs, inst.URI)
				}
			}
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RiskCode > out[j].RiskCode })
	return out, nil
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " ("); i > 0 {
		return s[:i]
	}
	return s
}

func zapRiskLabel(code int) string {
	switch code {
	case 3:
		return "high"
	case 2:
		return "medium"
	case 1:
		return "low"
	default:
		return "info"
	}
}

// renderWebCrawlFindings renders findings capped at limit, redacting any
// request-file secret that leaked into a URI or description.
func renderWebCrawlFindings(target, backend string, findings []webCrawlFinding, limit int, saved string, secrets []string) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[zapRiskLabel(f.RiskCode)]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "web_crawl (%s) on %s: %d findings", backend, target, len(findings))
	var parts []string
	for _, s := range []string{"high", "medium", "low", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if len(parts) > 0 {
		b.WriteString(" (" + strings.Join(parts, ", ") + ")")
	}
	b.WriteString("\n")
	for i, f := range findings {
		if i == limit {
			fmt.Fprintf(&b, "... %d more in the saved file\n", len(findings)-limit)
			break
		}
		fmt.Fprintf(&b, "%d. [%s] %s", i+1, zapRiskLabel(f.RiskCode), f.Name)
		if f.CWE != "" && f.CWE != "0" {
			fmt.Fprintf(&b, " (CWE-%s)", f.CWE)
		}
		fmt.Fprintf(&b, " - %d instance(s)", f.Count)
		if len(f.URIs) > 0 {
			fmt.Fprintf(&b, ", e.g. %s", f.URIs[0])
		}
		b.WriteString("\n")
	}
	if saved != "" {
		b.WriteString("Full results: " + saved + "\n")
	}
	return sanitizeRequestOutput([]byte(b.String()), secrets)
}
