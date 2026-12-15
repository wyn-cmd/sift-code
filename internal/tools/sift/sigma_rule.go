package sift

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// sigmaRule is one parsed Sigma rule: its search identifiers and the parsed
// condition that combines them.
type sigmaRule struct {
	title     string
	level     string
	tags      []string
	searches  map[string]sigmaSearch
	condition sigmaExpr
	agg       *sigmaAgg
	problems  []string
	warnings  []string
}

var (
	sigmaStatuses  = []string{"stable", "test", "experimental", "deprecated", "unsupported"}
	sigmaLevels    = []string{"informational", "low", "medium", "high", "critical"}
	sigmaModifiers = []string{"contains", "startswith", "endswith", "all", "base64", "base64offset", "utf16le", "utf16be", "utf16", "wide",
		"windash", "re", "i", "m", "s", "cidr", "exists", "cased", "expand", "fieldref", "gt", "gte", "lt", "lte"}
	sigmaUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	sigmaDate   = regexp.MustCompile(`^\d{4}[-/]\d{2}[-/]\d{2}$`)
	sigmaAttack = regexp.MustCompile(`^attack\.(t\d{4}(\.\d{3})?|g\d{4}|s\d{4}|[a-z][a-z-]+)$`)
	sigmaIdent  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// parseSigma reads one rule document. Problems make the rule invalid; warnings do not.
func parseSigma(doc []byte) sigmaRule {
	r := sigmaRule{searches: map[string]sigmaSearch{}}
	var top map[string]any
	if err := yaml.Unmarshal(doc, &top); err != nil {
		r.problems = append(r.problems, "not valid YAML: "+err.Error())
		return r
	}
	r.title, _ = top["title"].(string)
	if strings.TrimSpace(r.title) == "" {
		r.problems = append(r.problems, "title is required")
	}
	if id, ok := top["id"]; ok {
		if s, _ := id.(string); !sigmaUUID.MatchString(s) {
			r.problems = append(r.problems, "id must be a UUID")
		}
	} else {
		r.warnings = append(r.warnings, "no id: add a UUID so the rule can be tracked")
	}
	r.checkEnum(top, "status", sigmaStatuses)
	r.checkEnum(top, "level", sigmaLevels)
	r.level, _ = top["level"].(string)
	for _, k := range []string{"date", "modified"} {
		if v, ok := top[k]; ok {
			if s, _ := v.(string); !sigmaDate.MatchString(s) {
				r.warnings = append(r.warnings, k+" should be YYYY-MM-DD (quote it so YAML keeps it a string)")
			}
		}
	}
	r.checkTags(top["tags"])
	r.checkLogsource(top["logsource"])
	det, ok := top["detection"].(map[string]any)
	if !ok {
		r.problems = append(r.problems, "detection is required and must be a map")
		return r
	}
	r.parseDetection(det)
	return r
}

func (r *sigmaRule) checkEnum(top map[string]any, key string, allowed []string) {
	v, ok := top[key]
	if !ok {
		return
	}
	if s, _ := v.(string); !slices.Contains(allowed, s) {
		r.problems = append(r.problems, fmt.Sprintf("%s %v: want one of %s", key, v, strings.Join(allowed, ", ")))
	}
}

func (r *sigmaRule) checkTags(v any) {
	if v == nil {
		r.warnings = append(r.warnings, "no tags: add attack.* tags so findings map to MITRE ATT&CK")
		return
	}
	list, ok := v.([]any)
	if !ok {
		r.problems = append(r.problems, "tags must be a list")
		return
	}
	for _, t := range list {
		s, _ := t.(string)
		r.tags = append(r.tags, s)
		if strings.HasPrefix(s, "attack.") && !sigmaAttack.MatchString(strings.ToLower(s)) {
			r.warnings = append(r.warnings, fmt.Sprintf("tag %q is not an ATT&CK technique (attack.t1234 or attack.t1234.001) or tactic", s))
		}
	}
}

func (r *sigmaRule) checkLogsource(v any) {
	ls, ok := v.(map[string]any)
	if !ok {
		r.problems = append(r.problems, "logsource is required and must be a map")
		return
	}
	for _, k := range []string{"product", "category", "service"} {
		if s, _ := ls[k].(string); s != "" {
			return
		}
	}
	r.problems = append(r.problems, "logsource needs at least one of product, category, service")
}

func (r *sigmaRule) parseDetection(det map[string]any) {
	var conds []string
	switch c := det["condition"].(type) {
	case string:
		conds = []string{c}
	case []any:
		for _, x := range c {
			if s, ok := x.(string); ok {
				conds = append(conds, s)
			}
		}
	}
	if len(conds) == 0 {
		r.problems = append(r.problems, "detection.condition is required")
	}
	for name, body := range det {
		if name == "condition" || name == "timeframe" {
			continue
		}
		if !sigmaIdent.MatchString(name) {
			r.problems = append(r.problems, fmt.Sprintf("search identifier %q must be letters, digits and underscores", name))
			continue
		}
		s, problems := parseSearch(body)
		r.searches[name] = s
		for _, p := range problems {
			r.problems = append(r.problems, name+": "+p)
		}
	}
	if len(r.searches) == 0 {
		r.problems = append(r.problems, "detection has no search identifiers")
	}
	var exprs []sigmaExpr
	for _, c := range conds {
		e, agg, err := parseCondition(c, r.searchNames())
		if err != nil {
			r.problems = append(r.problems, "condition: "+err.Error())
			continue
		}
		if agg != nil {
			if len(conds) > 1 {
				r.problems = append(r.problems, "condition: an aggregation needs a single condition")
			}
			r.agg = agg
		}
		exprs = append(exprs, e)
	}
	if tf, ok := det["timeframe"]; ok {
		d, err := parseSigmaTimeframe(tf)
		switch {
		case err != nil:
			r.problems = append(r.problems, "timeframe: "+err.Error())
		case r.agg == nil:
			r.warnings = append(r.warnings, "timeframe has no effect without an aggregation after |")
		default:
			r.agg.window = d
		}
	} else if r.agg != nil {
		r.warnings = append(r.warnings, "aggregation without a timeframe counts over the whole log")
	}
	if len(exprs) > 0 {
		r.condition = sigmaOr(exprs)
	}
}

func (r *sigmaRule) searchNames() []string {
	names := make([]string, 0, len(r.searches))
	for n := range r.searches {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// matchNames expands a condition reference, which may hold * wildcards.
func matchNames(pattern string, names []string) []string {
	var out []string
	for _, n := range names {
		if ok, _ := path.Match(pattern, n); ok {
			out = append(out, n)
		}
	}
	return out
}
