package sift

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// sigmaSearch is one search identifier: field sets ORed together, or keywords.
type sigmaSearch struct {
	alts       [][]sigmaField
	keywords   []func(string) bool
	untestable string
}

type sigmaField struct {
	name     string
	all      bool
	exists   *bool
	matchers []func(any) bool
}

var sigmaUntestable = []string{"base64", "base64offset", "utf16le", "utf16be", "utf16", "wide", "expand", "fieldref"}

// sigmaDashes are the characters the windash modifier lets stand for "-":
// slash, en dash, em dash, and horizontal bar.
var sigmaDashes = []string{"/", "\xe2\x80\x93", "\xe2\x80\x94", "\xe2\x80\x95"}

func parseSearch(body any) (sigmaSearch, []string) {
	var s sigmaSearch
	var problems []string
	addSet := func(m map[string]any) {
		set, p := s.parseFieldSet(m)
		problems = append(problems, p...)
		s.alts = append(s.alts, set)
	}
	switch b := body.(type) {
	case map[string]any:
		addSet(b)
	case []any:
		for _, item := range b {
			if m, ok := item.(map[string]any); ok {
				addSet(m)
				continue
			}
			s.keywords = append(s.keywords, keywordMatcher(fmt.Sprint(item)))
		}
	case nil:
		problems = append(problems, "is empty")
	default:
		s.keywords = append(s.keywords, keywordMatcher(fmt.Sprint(b)))
	}
	return s, problems
}

func (s *sigmaSearch) parseFieldSet(m map[string]any) ([]sigmaField, []string) {
	var set []sigmaField
	var problems []string
	for key, raw := range m {
		parts := strings.Split(key, "|")
		f := sigmaField{name: parts[0]}
		mods := parts[1:]
		for _, mod := range mods {
			if !slices.Contains(sigmaModifiers, mod) {
				problems = append(problems, fmt.Sprintf("%s: unknown modifier %q", key, mod))
			}
			if slices.Contains(sigmaUntestable, mod) && s.untestable == "" {
				s.untestable = mod
			}
		}
		f.all = slices.Contains(mods, "all")
		if slices.Contains(mods, "exists") {
			want, ok := raw.(bool)
			if !ok {
				problems = append(problems, key+": exists takes true or false")
			}
			f.exists = &want
			set = append(set, f)
			continue
		}
		values, ok := raw.([]any)
		if !ok {
			values = []any{raw}
		}
		for _, v := range values {
			vm, err := valueMatcher(v, mods)
			if err != nil {
				problems = append(problems, key+": "+err.Error())
				continue
			}
			f.matchers = append(f.matchers, vm)
		}
		set = append(set, f)
	}
	return set, problems
}

func valueMatcher(v any, mods []string) (func(any) bool, error) {
	if v == nil {
		return func(a any) bool { return a == nil }, nil
	}
	pat := fmt.Sprint(v)
	switch {
	case slices.Contains(mods, "cidr"):
		_, n, err := net.ParseCIDR(pat)
		if err != nil {
			return nil, fmt.Errorf("cidr %q: %w", pat, err)
		}
		return func(a any) bool { ip := net.ParseIP(fmt.Sprint(a)); return ip != nil && n.Contains(ip) }, nil
	case slices.ContainsFunc(mods, isNumericModifier):
		return numericMatcher(pat, mods)
	case slices.Contains(mods, "re"):
		var flags strings.Builder
		for _, f := range []string{"i", "m", "s"} {
			if slices.Contains(mods, f) {
				flags.WriteString(f)
			}
		}
		if flags.Len() > 0 {
			pat = "(?" + flags.String() + ")" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("regular expression is not RE2-compatible: %w", err)
		}
		return func(a any) bool { return a != nil && re.MatchString(fmt.Sprint(a)) }, nil
	}
	switch {
	case slices.Contains(mods, "contains"):
		pat = "*" + pat + "*"
	case slices.Contains(mods, "startswith"):
		pat += "*"
	case slices.Contains(mods, "endswith"):
		pat = "*" + pat
	}
	variants := []string{pat}
	if slices.Contains(mods, "windash") {
		for _, alt := range sigmaDashes {
			variants = append(variants, strings.ReplaceAll(pat, "-", alt))
		}
	}
	res := make([]*regexp.Regexp, 0, len(variants))
	for _, p := range variants {
		res = append(res, wildcardRegexp(p, slices.Contains(mods, "cased")))
	}
	return func(a any) bool {
		if a == nil {
			return false
		}
		s := fmt.Sprint(a)
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(s) })
	}, nil
}

func isNumericModifier(m string) bool { return m == "gt" || m == "gte" || m == "lt" || m == "lte" }

func numericMatcher(pat string, mods []string) (func(any) bool, error) {
	want, err := strconv.ParseFloat(pat, 64)
	if err != nil {
		return nil, fmt.Errorf("%q is not a number", pat)
	}
	op := mods[slices.IndexFunc(mods, isNumericModifier)]
	return func(a any) bool {
		got, err := strconv.ParseFloat(fmt.Sprint(a), 64)
		if err != nil {
			return false
		}
		switch op {
		case "gt":
			return got > want
		case "gte":
			return got >= want
		case "lt":
			return got < want
		}
		return got <= want
	}, nil
}

// wildcardRegexp turns a Sigma value (* and ? wildcards, backslash escapes) into an anchored regexp.
func wildcardRegexp(p string, cased bool) *regexp.Regexp {
	var b strings.Builder
	if cased {
		b.WriteString("(?s)^")
	} else {
		b.WriteString("(?is)^")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p) && strings.ContainsRune("*?\\", rune(p[i+1])):
			b.WriteString(regexp.QuoteMeta(string(p[i+1])))
			i++
		case c == '*':
			b.WriteString(".*")
		case c == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func keywordMatcher(k string) func(string) bool {
	return wildcardRegexp("*"+k+"*", false).MatchString
}

// sigmaEvent is one log record: decoded JSON, or a text line under "message".
type sigmaEvent map[string]any

func (e sigmaEvent) field(name string) (any, bool) {
	if v, ok := e[name]; ok {
		return v, true
	}
	if strings.Contains(name, ".") {
		var cur any = map[string]any(e)
		for part := range strings.SplitSeq(name, ".") {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			if cur, ok = m[part]; !ok {
				return nil, false
			}
		}
		return cur, true
	}
	for k, v := range e {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

func collectStrings(out *[]string, v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, y := range x {
			collectStrings(out, y)
		}
	case []any:
		for _, y := range x {
			collectStrings(out, y)
		}
	case nil:
	default:
		*out = append(*out, fmt.Sprint(x))
	}
}

func (s sigmaSearch) match(e sigmaEvent) bool {
	if len(s.keywords) > 0 {
		var all []string
		collectStrings(&all, map[string]any(e))
		for _, k := range s.keywords {
			if slices.ContainsFunc(all, k) {
				return true
			}
		}
		return false
	}
	return slices.ContainsFunc(s.alts, func(set []sigmaField) bool { return fieldSetMatches(set, e) })
}

func fieldSetMatches(set []sigmaField, e sigmaEvent) bool {
	for _, f := range set {
		v, present := e.field(f.name)
		if f.exists != nil {
			if present != *f.exists {
				return false
			}
			continue
		}
		vals := []any{v}
		if list, ok := v.([]any); ok {
			vals = list
		}
		hit := func(m func(any) bool) bool { return slices.ContainsFunc(vals, m) }
		if f.all {
			for _, m := range f.matchers {
				if !hit(m) {
					return false
				}
			}
		} else if !slices.ContainsFunc(f.matchers, hit) {
			return false
		}
	}
	return true
}
