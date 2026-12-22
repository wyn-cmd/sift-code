package sift

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

var navigatorScore = map[string]int{"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 10}

var navigatorColor = map[string]string{
	"critical": "#b00020",
	"high":     "#e65100",
	"medium":   "#f9a825",
	"low":      "#2e7d32",
	"info":     "#546e7a",
}

// buildAttackNavigatorLayer projects findings that cite ATT&CK techniques into
// an ATT&CK Navigator layer; no cited technique yields nil.
func buildAttackNavigatorLayer(fs []reportFinding, name string, at time.Time) (map[string]any, bool) {
	type entry struct {
		score   int
		sev     string
		counts  map[string]int
		titles  []string
		seenTil map[string]bool
	}
	byID := map[string]*entry{}
	for _, f := range fs {
		score := navigatorScore[f.Severity]
		for _, id := range f.Attack {
			e := byID[id]
			if e == nil {
				e = &entry{sev: f.Severity, counts: map[string]int{}, seenTil: map[string]bool{}}
				byID[id] = e
			}
			if score > e.score {
				e.score, e.sev = score, f.Severity
			}
			e.counts[f.Severity]++
			if !e.seenTil[f.Title] && len(e.titles) < 8 {
				e.seenTil[f.Title] = true
				e.titles = append(e.titles, f.Title)
			}
		}
	}
	if len(byID) == 0 {
		return nil, false
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	techniques := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		e := byID[id]
		var countParts []string
		for _, sev := range reportSeverities {
			if e.counts[sev] > 0 {
				countParts = append(countParts, sev+"="+strconv.Itoa(e.counts[sev]))
			}
		}
		comment := strings.Join(countParts, " ") + ": " + oneLine(strings.Join(e.titles, "; "), 300)
		techniques = append(techniques, map[string]any{
			"techniqueID": id,
			"score":       e.score,
			"color":       navigatorColor[e.sev],
			"comment":     comment,
			"enabled":     true,
		})
	}
	layerName := strings.TrimSpace(name)
	if layerName == "" {
		layerName = "sift-code findings"
	}
	layer := map[string]any{
		"name":         layerName,
		"versions":     map[string]any{"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
		"domain":       "enterprise-attack",
		"description":  "Findings exported by sift-code on " + at.Format("2006-01-02") + "; scores follow the highest finding severity.",
		"sorting":      3,
		"hideDisabled": false,
		"techniques":   techniques,
		"gradient": map[string]any{
			"colors":   []string{"#ffffff", "#b00020"},
			"minValue": 0,
			"maxValue": 100,
		},
		"legendItems": []map[string]any{
			{"label": "critical", "color": navigatorColor["critical"]},
			{"label": "high", "color": navigatorColor["high"]},
			{"label": "medium", "color": navigatorColor["medium"]},
			{"label": "low", "color": navigatorColor["low"]},
			{"label": "info", "color": navigatorColor["info"]},
		},
		"metadata": []map[string]any{
			{"name": "source", "value": "sift-code report_export"},
		},
	}
	return layer, true
}
