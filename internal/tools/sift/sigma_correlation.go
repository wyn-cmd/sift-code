package sift

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sigmaCorrelation is a Sigma correlation rule: a count, a distinct-value
// count, or a temporal sequence over the matches of other rules.
type sigmaCorrelation struct {
	kind      string
	rules     []string
	refs      []*sigmaRule
	groupBy   []string
	aliases   map[string]map[string]string
	window    time.Duration
	op        string
	threshold float64
	field     string
}

var (
	sigmaCorrKinds = []string{"event_count", "value_count", "value_sum", "value_avg", "temporal", "temporal_ordered"}
	sigmaCorrOps   = map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "="}
	errCorrNested  = errors.New("a rule that itself uses an aggregation, near or correlation cannot be a correlation input")
)

type corrPoint struct {
	idx, rule int
	at        time.Time
}

func (r *sigmaRule) parseCorrelation(v any) {
	m, ok := v.(map[string]any)
	if !ok {
		r.problems = append(r.problems, "correlation must be a map")
		return
	}
	c := &sigmaCorrelation{kind: fmt.Sprint(m["type"])}
	r.corr = c
	if !slices.Contains(sigmaCorrKinds, c.kind) {
		r.problems = append(r.problems, fmt.Sprintf("correlation type %v: want one of %s", m["type"], strings.Join(sigmaCorrKinds, ", ")))
	}
	c.rules = stringList(m["rules"])
	if len(c.rules) == 0 {
		r.problems = append(r.problems, "correlation.rules must name at least one rule by name or id")
	}
	c.groupBy = stringList(m["group-by"])
	if d, err := parseSigmaTimeframe(m["timespan"]); err != nil {
		r.problems = append(r.problems, "correlation.timespan: "+err.Error())
	} else {
		c.window = d
	}
	c.parseAliases(r, m["aliases"])
	c.parseCondition(r, m["condition"])
}

func (c *sigmaCorrelation) parseAliases(r *sigmaRule, v any) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	c.aliases = map[string]map[string]string{}
	for alias, body := range m {
		per, ok := body.(map[string]any)
		if !ok {
			r.problems = append(r.problems, "alias "+alias+" must map a rule to a field")
			continue
		}
		c.aliases[alias] = map[string]string{}
		for rule, f := range per {
			c.aliases[alias][rule] = fmt.Sprint(f)
		}
	}
}

func (c *sigmaCorrelation) parseCondition(r *sigmaRule, v any) {
	m, _ := v.(map[string]any)
	for key, val := range m {
		if op, ok := sigmaCorrOps[key]; ok {
			n, err := strconv.ParseFloat(fmt.Sprint(val), 64)
			if err != nil {
				r.problems = append(r.problems, "correlation.condition."+key+" must be a number")
			}
			c.op, c.threshold = op, n
		} else if key == "field" {
			c.field = fmt.Sprint(val)
		} else {
			r.problems = append(r.problems, fmt.Sprintf("correlation.condition: unknown key %q", key))
		}
	}
	switch c.kind {
	case "event_count", "value_count", "value_sum", "value_avg":
		if c.op == "" {
			r.problems = append(r.problems, "correlation.condition needs one of gt, gte, lt, lte, eq")
		}
	case "temporal", "temporal_ordered":
		if c.op != "" {
			r.warnings = append(r.warnings, "a condition has no effect on a temporal rule: every listed rule must match inside the timespan")
		}
	}
	if strings.HasPrefix(c.kind, "value_") && c.field == "" {
		r.problems = append(r.problems, c.kind+" needs condition.field")
	}
}

func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return nil
}

// resolveCorrelations points every correlation rule at the rules it names, by
// name or id, across all rules of the run.
func resolveCorrelations(rules []*sigmaRule) {
	byRef := map[string]*sigmaRule{}
	for _, r := range rules {
		if r.corr != nil {
			continue
		}
		if r.name != "" {
			byRef[r.name] = r
		}
		if r.id != "" {
			byRef[r.id] = r
		}
	}
	for _, r := range rules {
		if r.corr == nil {
			continue
		}
		for _, ref := range r.corr.rules {
			target, ok := byRef[ref]
			if !ok {
				r.problems = append(r.problems, fmt.Sprintf("correlation.rules: %q matches no detection rule's name or id in this run", ref))
			}
			r.corr.refs = append(r.corr.refs, target)
		}
	}
}

// field names the event field a group-by entry reads for one referenced rule.
func (c *sigmaCorrelation) fieldFor(name string, rule int) string {
	if per, ok := c.aliases[name]; ok {
		if f, ok := per[c.rules[rule]]; ok {
			return f
		}
	}
	return name
}

func (c *sigmaCorrelation) groupKey(e sigmaEvent, rule int) (string, bool) {
	var parts []string
	for _, g := range c.groupBy {
		v, ok := e.field(c.fieldFor(g, rule))
		if !ok {
			return "", false
		}
		parts = append(parts, fmt.Sprint(v))
	}
	return strings.Join(parts, "\x00"), true
}

func (c *sigmaCorrelation) String() string {
	s := c.kind
	if c.op != "" {
		s += " " + c.op + " " + strconv.FormatFloat(c.threshold, 'f', -1, 64)
	}
	if c.field != "" {
		s += " of " + c.field
	}
	if len(c.groupBy) > 0 {
		s += " by " + strings.Join(c.groupBy, ", ")
	}
	return s + " within " + c.window.String()
}

// points collects each referenced rule's matches grouped by key. A non-empty
// note says why the correlation could not be tested.
func (c *sigmaCorrelation) points(events []sigmaEvent) (map[string][]corrPoint, string) {
	groups := map[string][]corrPoint{}
	for ri, ref := range c.refs {
		if ref == nil || len(ref.problems) > 0 {
			return nil, "a rule it names is missing or invalid"
		}
		if ref.agg != nil || ref.near != nil || ref.corr != nil {
			return nil, errCorrNested.Error()
		}
		for _, s := range ref.searches {
			if s.untestable != "" {
				return nil, "the " + s.untestable + " modifier in a rule it names needs a backend conversion"
			}
		}
		for i, e := range events {
			if !ref.condition.eval(ref.searches, e) {
				continue
			}
			at, ok := sigmaEventTime(e)
			if !ok {
				return nil, "a correlation needs a parseable timestamp (@timestamp, timestamp, time, ...) on every matching event"
			}
			if key, ok := c.groupKey(e, ri); ok {
				groups[key] = append(groups[key], corrPoint{idx: i, rule: ri, at: at})
			}
		}
	}
	for _, pts := range groups {
		sort.SliceStable(pts, func(a, b int) bool {
			if !pts[a].at.Equal(pts[b].at) {
				return pts[a].at.Before(pts[b].at)
			}
			return pts[a].idx < pts[b].idx
		})
	}
	return groups, ""
}

// hits returns the lines of events in every group & window where the
// correlation holds, & the number of groups that triggered.
func (c *sigmaCorrelation) hits(events []sigmaEvent, lines []int) (hit []int, groups int, note string) {
	byGroup, note := c.points(events)
	if note != "" {
		return nil, 0, note
	}
	seen := map[int]bool{}
	for _, pts := range byGroup {
		var marked []int
		if c.kind == "temporal_ordered" {
			marked = c.orderedWindows(pts)
		} else {
			marked = c.slidingWindows(pts, events)
		}
		for _, p := range marked {
			seen[pts[p].idx] = true
		}
		if len(marked) > 0 {
			groups++
		}
	}
	for i := range seen {
		hit = append(hit, lines[i])
	}
	sort.Ints(hit)
	return hit, groups, ""
}

// slidingWindows returns the positions of points inside every window, ending
// at a point, in which the correlation holds.
func (c *sigmaCorrelation) slidingWindows(pts []corrPoint, events []sigmaEvent) []int {
	var marked []int
	inWindow := map[int]int{}
	values := map[string]int{}
	perRule := make([]int, len(c.rules))
	var sum float64
	var nums int
	valueOf := func(p corrPoint) (string, bool) {
		v, ok := events[p.idx].field(c.fieldFor(c.field, p.rule))
		return fmt.Sprint(v), ok
	}
	add := func(p corrPoint, d int) {
		inWindow[p.idx] += d
		if inWindow[p.idx] == 0 {
			delete(inWindow, p.idx)
		}
		perRule[p.rule] += d
		v, ok := valueOf(p)
		if !ok {
			return
		}
		switch c.kind {
		case "value_count":
			if values[v] += d; values[v] == 0 {
				delete(values, v)
			}
		case "value_sum", "value_avg":
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				sum += float64(d) * f
				nums += d
			}
		}
	}
	left, last := 0, -1
	for right := range pts {
		add(pts[right], 1)
		for pts[right].at.Sub(pts[left].at) > c.window {
			add(pts[left], -1)
			left++
		}
		if !c.holds(corrWindow{events: len(inWindow), distinct: len(values), perRule: perRule, sum: sum, nums: nums}) {
			continue
		}
		for p := max(left, last+1); p <= right; p++ {
			marked = append(marked, p)
		}
		last = right
	}
	return marked
}

// corrWindow is what a sliding window holds at one moment.
type corrWindow struct {
	events, distinct, nums int
	perRule                []int
	sum                    float64
}

func (c *sigmaCorrelation) holds(w corrWindow) bool {
	switch c.kind {
	case "event_count":
		return compareFloat(float64(w.events), c.op, c.threshold)
	case "value_count":
		return compareFloat(float64(w.distinct), c.op, c.threshold)
	case "value_sum":
		return w.nums > 0 && compareFloat(w.sum, c.op, c.threshold)
	case "value_avg":
		return w.nums > 0 && compareFloat(w.sum/float64(w.nums), c.op, c.threshold)
	}
	return !slices.Contains(w.perRule, 0)
}

func compareFloat(v float64, op string, t float64) bool {
	switch op {
	case "<":
		return v < t
	case "<=":
		return v <= t
	case ">":
		return v > t
	case ">=":
		return v >= t
	}
	return v == t
}

// orderedWindows finds every start on the first rule from which the other
// rules follow in listed order, each on a different event, inside the timespan.
func (c *sigmaCorrelation) orderedWindows(pts []corrPoint) []int {
	byRule := make([][]int, len(c.rules))
	for p, pt := range pts {
		byRule[pt.rule] = append(byRule[pt.rule], p)
	}
	seen := map[int]bool{}
	for _, start := range byRule[0] {
		chain := []int{start}
		for ri := 1; ri < len(c.rules); ri++ {
			next := c.after(pts, byRule[ri], chain)
			if next < 0 || pts[next].at.Sub(pts[start].at) > c.window {
				chain = nil
				break
			}
			chain = append(chain, next)
		}
		for _, p := range chain {
			seen[p] = true
		}
	}
	marked := make([]int, 0, len(seen))
	for p := range seen {
		marked = append(marked, p)
	}
	sort.Ints(marked)
	return marked
}

// after is the first position in list later than the chain's last point whose
// event the chain has not already used, or -1.
func (c *sigmaCorrelation) after(pts []corrPoint, list, chain []int) int {
	for k := sort.SearchInts(list, chain[len(chain)-1]+1); k < len(list); k++ {
		used := false
		for _, p := range chain {
			used = used || pts[p].idx == pts[list[k]].idx
		}
		if !used {
			return list[k]
		}
	}
	return -1
}
