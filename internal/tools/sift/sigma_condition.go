package sift

import (
	"errors"
	"fmt"
	"strings"
)

// sigmaExpr is a parsed detection condition over a rule's search identifiers.
type sigmaExpr struct {
	op    string // "id", "and", "or", "not", "all"
	name  string
	parts []sigmaExpr
}

func sigmaOr(parts []sigmaExpr) sigmaExpr {
	if len(parts) == 1 {
		return parts[0]
	}
	return sigmaExpr{op: "or", parts: parts}
}

func (x sigmaExpr) eval(searches map[string]sigmaSearch, e sigmaEvent) bool {
	switch x.op {
	case "id":
		return searches[x.name].match(e)
	case "not":
		return !x.parts[0].eval(searches, e)
	case "and", "all":
		for _, p := range x.parts {
			if !p.eval(searches, e) {
				return false
			}
		}
		return true
	}
	for _, p := range x.parts {
		if p.eval(searches, e) {
			return true
		}
	}
	return false
}

type condParser struct {
	toks  []string
	pos   int
	names []string
}

// parseCondition parses and/or/not, parentheses, "1 of X*", "all of X*", and
// "them", checking every reference against the rule's search identifiers. Text
// after the first | is a legacy aggregation, returned separately.
func parseCondition(s string, names []string) (sigmaExpr, *sigmaAgg, error) {
	s, aggText, hasAgg := strings.Cut(s, "|")
	var agg *sigmaAgg
	if hasAgg {
		var err error
		if agg, err = parseSigmaAggregation(aggText); err != nil {
			return sigmaExpr{}, nil, err
		}
	}
	x, err := parseBoolCondition(s, names)
	return x, agg, err
}

func parseBoolCondition(s string, names []string) (sigmaExpr, error) {
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	p := &condParser{toks: strings.Fields(s), names: names}
	if len(p.toks) == 0 {
		return sigmaExpr{}, errors.New("is empty")
	}
	x, err := p.or()
	if err != nil {
		return sigmaExpr{}, err
	}
	if p.pos != len(p.toks) {
		return sigmaExpr{}, fmt.Errorf("unexpected %q", p.toks[p.pos])
	}
	return x, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) or() (sigmaExpr, error) {
	return p.chain("or", p.and)
}

func (p *condParser) and() (sigmaExpr, error) {
	return p.chain("and", p.not)
}

func (p *condParser) chain(op string, next func() (sigmaExpr, error)) (sigmaExpr, error) {
	first, err := next()
	if err != nil {
		return sigmaExpr{}, err
	}
	parts := []sigmaExpr{first}
	for p.peek() == op {
		p.pos++
		x, err := next()
		if err != nil {
			return sigmaExpr{}, err
		}
		parts = append(parts, x)
	}
	if len(parts) == 1 {
		return first, nil
	}
	return sigmaExpr{op: op, parts: parts}, nil
}

func (p *condParser) not() (sigmaExpr, error) {
	if p.peek() == "not" {
		p.pos++
		x, err := p.not()
		if err != nil {
			return sigmaExpr{}, err
		}
		return sigmaExpr{op: "not", parts: []sigmaExpr{x}}, nil
	}
	return p.primary()
}

func (p *condParser) primary() (sigmaExpr, error) {
	t := p.peek()
	switch t {
	case "":
		return sigmaExpr{}, errors.New("ends early")
	case "(":
		p.pos++
		x, err := p.or()
		if err != nil {
			return sigmaExpr{}, err
		}
		if p.peek() != ")" {
			return sigmaExpr{}, errors.New("missing )")
		}
		p.pos++
		return x, nil
	case "1", "all", "any":
		return p.quantified(t)
	case ")", "and", "or", "of":
		return sigmaExpr{}, fmt.Errorf("unexpected %q", t)
	}
	name := p.toks[p.pos]
	p.pos++
	if len(matchNames(name, p.names)) != 1 || strings.Contains(name, "*") {
		return sigmaExpr{}, fmt.Errorf("%q is not a search identifier in detection", name)
	}
	return sigmaExpr{op: "id", name: name}, nil
}

func (p *condParser) quantified(q string) (sigmaExpr, error) {
	if q == "any" {
		return sigmaExpr{}, errors.New(`"any of" is not Sigma: use "1 of"`)
	}
	p.pos++
	if p.peek() != "of" {
		return sigmaExpr{}, fmt.Errorf("%q must be followed by of", q)
	}
	p.pos++
	target := p.peek()
	if target == "" {
		return sigmaExpr{}, errors.New("of needs a pattern or them")
	}
	p.pos++
	pattern := p.toks[p.pos-1]
	if target == "them" {
		pattern = "*"
	}
	matched := matchNames(pattern, p.names)
	if len(matched) == 0 {
		return sigmaExpr{}, fmt.Errorf("%q matches no search identifier", pattern)
	}
	parts := make([]sigmaExpr, len(matched))
	for i, n := range matched {
		parts[i] = sigmaExpr{op: "id", name: n}
	}
	op := "or"
	if q == "all" {
		op = "all"
	}
	return sigmaExpr{op: op, parts: parts}, nil
}
