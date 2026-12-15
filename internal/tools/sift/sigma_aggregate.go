package sift

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sigmaAgg is a legacy Sigma aggregation: "<search> | count(field) by group > 5".
type sigmaAgg struct {
	fn, field, by, op string
	threshold         float64
	window            time.Duration
}

var (
	sigmaAggRE       = regexp.MustCompile(`^(count|min|max|avg|sum)\s*\(\s*([A-Za-z0-9_.@-]*)\s*\)\s*(?:by\s+([A-Za-z0-9_.@-]+)\s*)?(<=|>=|==|=|<|>)\s*(-?[0-9]+(?:\.[0-9]+)?)$`)
	sigmaTimeframeRE = regexp.MustCompile(`^(\d+)\s*([smhdw])$`)
	sigmaTimeKeys    = []string{"@timestamp", "timestamp", "time", "UtcTime", "SystemTime", "TimeCreated", "EventTime", "datetime", "ts", "date"}
	sigmaTimeLayouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05Z07:00", time.RFC1123Z, time.RFC1123, "Jan _2 15:04:05"}
	errSigmaNear     = errors.New("the near aggregation is not supported")
)

// parseSigmaAggregation reads the text after the first | of a condition.
func parseSigmaAggregation(text string) (*sigmaAgg, error) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "|") {
		return nil, errors.New("only one aggregation after | is supported")
	}
	if strings.HasPrefix(strings.ToLower(text), "near") {
		return nil, errSigmaNear
	}
	m := sigmaAggRE.FindStringSubmatch(strings.ToLower(text))
	if m == nil {
		return nil, fmt.Errorf("aggregation %q: want count()|min|max|avg|sum(field) [by field] <|<=|=|>=|> number", text)
	}
	// Field names are case-sensitive, so they are taken from the original text.
	orig := sigmaAggRE.FindStringSubmatch(sigmaLowerKeywords(text))
	if orig == nil {
		orig = m
	}
	threshold, _ := strconv.ParseFloat(m[5], 64)
	a := &sigmaAgg{fn: m[1], field: orig[2], by: orig[3], op: m[4], threshold: threshold}
	if a.op == "==" {
		a.op = "="
	}
	if a.fn != "count" && a.field == "" {
		return nil, fmt.Errorf("%s() needs a field", a.fn)
	}
	return a, nil
}

// sigmaLowerKeywords lowercases the function name, by & operator words but not field names.
func sigmaLowerKeywords(s string) string {
	re := regexp.MustCompile(`(?i)^(count|min|max|avg|sum)|\sby\s`)
	return re.ReplaceAllStringFunc(s, strings.ToLower)
}

func parseSigmaTimeframe(v any) (time.Duration, error) {
	s, ok := v.(string)
	if !ok {
		return 0, errors.New("timeframe must be a string such as 5m")
	}
	m := sigmaTimeframeRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return 0, fmt.Errorf("timeframe %q: want a number & one of s, m, h, d, w", s)
	}
	n, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	return time.Duration(n) * unit, nil
}

// sigmaEventTime reads an event's timestamp from the usual log fields.
func sigmaEventTime(e sigmaEvent) (time.Time, bool) {
	for _, k := range sigmaTimeKeys {
		v, ok := e.field(k)
		if !ok {
			continue
		}
		switch x := v.(type) {
		case float64:
			if x > 1e12 {
				return time.UnixMilli(int64(x)), true
			}
			return time.Unix(int64(x), 0), true
		case string:
			for _, layout := range sigmaTimeLayouts {
				if t, err := time.Parse(layout, x); err == nil {
					return t, true
				}
			}
		}
	}
	return time.Time{}, false
}

func (a *sigmaAgg) String() string {
	s := a.fn + "(" + a.field + ")"
	if a.by != "" {
		s += " by " + a.by
	}
	s += " " + a.op + " " + strconv.FormatFloat(a.threshold, 'f', -1, 64)
	if a.window > 0 {
		s += " within " + a.window.String()
	}
	return s
}

type aggPoint struct {
	idx int
	at  time.Time
}

// aggregateHits returns the lines of events in every group & window where the
// aggregate satisfies its comparison, & the number of groups that triggered. A
// non-empty note says why the rule could not be tested.
func (a *sigmaAgg) aggregateHits(matched []int, events []sigmaEvent, lines []int) (hits []int, groups int, note string) {
	byGroup := map[string][]aggPoint{}
	for _, i := range matched {
		key := ""
		if a.by != "" {
			if v, ok := events[i].field(a.by); ok {
				key = fmt.Sprint(v)
			}
		}
		p := aggPoint{idx: i}
		if a.window > 0 {
			at, ok := sigmaEventTime(events[i])
			if !ok {
				return nil, 0, "the timeframe needs a parseable timestamp (@timestamp, timestamp, time, ...) on every matching event"
			}
			p.at = at
		}
		byGroup[key] = append(byGroup[key], p)
	}
	seen := map[int]bool{}
	for _, pts := range byGroup {
		triggered := false
		sort.SliceStable(pts, func(i, j int) bool { return pts[i].at.Before(pts[j].at) })
		for i := range pts {
			end := len(pts)
			if a.window > 0 {
				end = i + 1
				for end < len(pts) && pts[end].at.Sub(pts[i].at) <= a.window {
					end++
				}
			} else if i > 0 {
				break
			}
			if a.holds(pts[i:end], events) {
				triggered = true
				for _, p := range pts[i:end] {
					seen[p.idx] = true
				}
			}
		}
		if triggered {
			groups++
		}
	}
	for i := range seen {
		hits = append(hits, lines[i])
	}
	sort.Ints(hits)
	return hits, groups, ""
}

// holds evaluates the aggregate over one group's events in one window.
func (a *sigmaAgg) holds(pts []aggPoint, events []sigmaEvent) bool {
	var value float64
	switch a.fn {
	case "count":
		if a.field == "" {
			value = float64(len(pts))
			break
		}
		distinct := map[string]bool{}
		for _, p := range pts {
			if v, ok := events[p.idx].field(a.field); ok {
				distinct[fmt.Sprint(v)] = true
			}
		}
		value = float64(len(distinct))
	default:
		var nums []float64
		for _, p := range pts {
			if v, ok := events[p.idx].field(a.field); ok {
				if f, err := strconv.ParseFloat(fmt.Sprint(v), 64); err == nil {
					nums = append(nums, f)
				}
			}
		}
		if len(nums) == 0 {
			return false
		}
		value = nums[0]
		sum := 0.0
		for _, f := range nums {
			sum += f
			switch a.fn {
			case "min":
				value = min(value, f)
			case "max":
				value = max(value, f)
			}
		}
		switch a.fn {
		case "sum":
			value = sum
		case "avg":
			value = sum / float64(len(nums))
		}
	}
	switch a.op {
	case "<":
		return value < a.threshold
	case "<=":
		return value <= a.threshold
	case ">":
		return value > a.threshold
	case ">=":
		return value >= a.threshold
	}
	return value == a.threshold
}
