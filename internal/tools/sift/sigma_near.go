package sift

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// nearTerm is one search a "near" condition looks for around a matched event.
type nearTerm struct {
	name   string
	negate bool
}

// sigmaNear is the legacy "| near a and not b" condition. The Sigma spec no
// longer defines it, so this is one reading: an event matching the main
// condition counts when every positive term has a matching event within the
// timeframe before or after it, and no negated term does.
type sigmaNear struct {
	terms  []nearTerm
	window time.Duration
}

var errNearNeedsTimeframe = errors.New("near needs a timeframe")

func isSigmaNear(text string) bool {
	f := strings.Fields(text)
	return len(f) > 0 && strings.EqualFold(f[0], "near")
}

// parseConditionWithNear is parseCondition plus the near form, which has no
// aggregation to return.
func parseConditionWithNear(s string, names []string) (sigmaExpr, *sigmaAgg, *sigmaNear, error) {
	left, text, ok := strings.Cut(s, "|")
	if !ok || !isSigmaNear(text) {
		x, agg, err := parseCondition(s, names)
		return x, agg, nil, err
	}
	x, err := parseBoolCondition(left, names)
	if err != nil {
		return sigmaExpr{}, nil, nil, err
	}
	n, err := parseSigmaNear(text, names)
	return x, nil, n, err
}

func parseSigmaNear(text string, names []string) (*sigmaNear, error) {
	toks := strings.Fields(text)[1:]
	n := &sigmaNear{}
	for i := 0; i < len(toks); {
		var term nearTerm
		if strings.EqualFold(toks[i], "not") {
			term.negate = true
			i++
		}
		if i >= len(toks) {
			return nil, errors.New("near ends after not")
		}
		term.name = toks[i]
		i++
		if !slices.Contains(names, term.name) {
			return nil, fmt.Errorf("near: %q is not a search identifier in detection", term.name)
		}
		n.terms = append(n.terms, term)
		if i == len(toks) {
			break
		}
		if !strings.EqualFold(toks[i], "and") || i+1 == len(toks) {
			return nil, fmt.Errorf("near: expected and followed by a search, got %q", toks[i])
		}
		i++
	}
	if len(n.terms) == 0 {
		return nil, errors.New("near needs at least one search identifier")
	}
	return n, nil
}

func (n *sigmaNear) String() string {
	parts := make([]string, len(n.terms))
	for i, t := range n.terms {
		parts[i] = t.name
		if t.negate {
			parts[i] = "not " + t.name
		}
	}
	return "near " + strings.Join(parts, " and ") + " within " + n.window.String()
}

// hits returns the lines of matched events with the right neighbours. A note
// says why the rule could not be tested.
func (n *sigmaNear) hits(r *sigmaRule, matched []int, events []sigmaEvent, lines []int) ([]int, string) {
	const note = "near needs a parseable timestamp on every event it compares"
	times := make([][]time.Time, len(n.terms))
	for ti, term := range n.terms {
		s := r.searches[term.name]
		for _, e := range events {
			if !s.match(e) {
				continue
			}
			at, ok := sigmaEventTime(e)
			if !ok {
				return nil, note
			}
			times[ti] = append(times[ti], at)
		}
		sort.Slice(times[ti], func(a, b int) bool { return times[ti][a].Before(times[ti][b]) })
	}
	var hits []int
	for _, i := range matched {
		at, ok := sigmaEventTime(events[i])
		if !ok {
			return nil, note
		}
		if n.holds(times, at) {
			hits = append(hits, lines[i])
		}
	}
	return hits, ""
}

func (n *sigmaNear) holds(times [][]time.Time, at time.Time) bool {
	for ti, term := range n.terms {
		if anyWithin(times[ti], at.Add(-n.window), at.Add(n.window)) == term.negate {
			return false
		}
	}
	return true
}

func anyWithin(sorted []time.Time, lo, hi time.Time) bool {
	i := sort.Search(len(sorted), func(k int) bool { return !sorted[k].Before(lo) })
	return i < len(sorted) && !sorted[i].After(hi)
}
