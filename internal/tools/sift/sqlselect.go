package sift

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrQueryRejected means the host refused a query before launching the engine.
var ErrQueryRejected = errors.New("query refused: only a single SELECT statement is accepted")

type sqlTokKind int

const (
	tokWord sqlTokKind = iota
	tokString
	tokQuotedIdent
	tokNumber
	tokBlob
	tokPunct
	tokParam
)

type sqlTok struct {
	kind       sqlTokKind
	text       string
	start, end int
}

// sideEffectFunctions are SQLite functions that load code or touch files and are refused wherever they are called.
var sideEffectFunctions = map[string]bool{
	"load_extension": true, "readfile": true, "writefile": true, "edit": true, "fts3_tokenizer": true,
}

// lexSQLite splits q into SQLite tokens, dropping whitespace and comments.
func lexSQLite(q string) ([]sqlTok, error) {
	var toks []sqlTok
	for i := 0; i < len(q); {
		next, err := skipTrivia(q, i)
		if err != nil {
			return nil, err
		}
		if next != i {
			i = next
			continue
		}
		tok, err := lexToken(q, i)
		if err != nil {
			return nil, err
		}
		toks = append(toks, tok)
		i = tok.end
	}
	return toks, nil
}

// skipTrivia returns the index past whitespace or one comment at i, or i itself.
func skipTrivia(q string, i int) (int, error) {
	r, w := utf8.DecodeRuneInString(q[i:])
	switch {
	case unicode.IsSpace(r):
		return i + w, nil
	case strings.HasPrefix(q[i:], "--"):
		if nl := strings.IndexByte(q[i:], '\n'); nl >= 0 {
			return i + nl + 1, nil
		}
		return len(q), nil
	case strings.HasPrefix(q[i:], "/*"):
		end := strings.Index(q[i+2:], "*/")
		if end < 0 {
			return 0, fmt.Errorf("%w: unterminated comment", ErrQueryRejected)
		}
		return i + 2 + end + 2, nil
	}
	return i, nil
}

func lexToken(q string, i int) (sqlTok, error) {
	r, _ := utf8.DecodeRuneInString(q[i:])
	switch {
	case r == '\'':
		return lexQuoted(q, i, i, '\'', tokString)
	case r == '"' || r == '`':
		return lexQuoted(q, i, i, byte(r), tokQuotedIdent)
	case r == '[':
		end := strings.IndexByte(q[i:], ']')
		if end < 0 {
			return sqlTok{}, fmt.Errorf("%w: unterminated identifier", ErrQueryRejected)
		}
		return sqlTok{kind: tokQuotedIdent, text: q[i : i+end+1], start: i, end: i + end + 1}, nil
	case (r == 'x' || r == 'X') && i+1 < len(q) && q[i+1] == '\'':
		return lexQuoted(q, i, i+1, '\'', tokBlob)
	case r == '?' || r == ':' || r == '@' || r == '$':
		return sqlTok{}, fmt.Errorf("%w: bound parameters are not supported", ErrQueryRejected)
	case r >= '0' && r <= '9' || r == '.' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9':
		return lexNumber(q, i), nil
	case r == '_' || unicode.IsLetter(r) || r >= utf8.RuneSelf:
		return lexWord(q, i), nil
	}
	return lexPunct(q, i, r)
}

func lexQuoted(q string, start, open int, quote byte, kind sqlTokKind) (sqlTok, error) {
	end, err := quotedEnd(q, open, quote)
	if err != nil {
		return sqlTok{}, err
	}
	return sqlTok{kind: kind, text: q[start:end], start: start, end: end}, nil
}

func lexNumber(q string, i int) sqlTok {
	j := i + 1
	for j < len(q) && (isWordByte(q[j]) || q[j] == '.' || (q[j] == '+' || q[j] == '-') && (q[j-1] == 'e' || q[j-1] == 'E')) {
		j++
	}
	return sqlTok{kind: tokNumber, text: q[i:j], start: i, end: j}
}

func lexWord(q string, i int) sqlTok {
	j := i
	for j < len(q) {
		r, w := utf8.DecodeRuneInString(q[j:])
		if j > i && r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && r < utf8.RuneSelf {
			break
		}
		j += w
	}
	return sqlTok{kind: tokWord, text: q[i:j], start: i, end: j}
}

func lexPunct(q string, i int, r rune) (sqlTok, error) {
	if !strings.ContainsRune("(),;.*+-/%<>=!|&~", r) {
		return sqlTok{}, fmt.Errorf("%w: unexpected character %q", ErrQueryRejected, r)
	}
	n := 1
	for _, op := range []string{"||", "<<", ">>", "<=", ">=", "==", "!=", "<>", "->>", "->"} {
		if strings.HasPrefix(q[i:], op) && len(op) > n {
			n = len(op)
		}
	}
	return sqlTok{kind: tokPunct, text: q[i : i+n], start: i, end: i + n}, nil
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// quotedEnd returns the index after the closing quote, honouring doubled quotes.
func quotedEnd(q string, i int, quote byte) (int, error) {
	for j := i + 1; j < len(q); j++ {
		if q[j] != quote {
			continue
		}
		if j+1 < len(q) && q[j+1] == quote {
			j++
			continue
		}
		return j + 1, nil
	}
	return 0, fmt.Errorf("%w: unterminated quoted text", ErrQueryRejected)
}

func isKeyword(t sqlTok, kw string) bool { return t.kind == tokWord && strings.EqualFold(t.text, kw) }

// singleSelect validates q as exactly one SELECT (optionally led by a WITH clause) and returns its text without comments or trailing semicolons.
func singleSelect(q string) (string, error) {
	toks, err := lexSQLite(q)
	if err != nil {
		return "", err
	}
	for len(toks) > 0 && toks[len(toks)-1].text == ";" {
		toks = toks[:len(toks)-1]
	}
	if len(toks) == 0 {
		return "", fmt.Errorf("%w: empty query", ErrQueryRejected)
	}
	depth := 0
	for i, t := range toks {
		switch {
		case t.kind != tokPunct:
		case t.text == "(":
			depth++
		case t.text == ")":
			depth--
			if depth < 0 {
				return "", fmt.Errorf("%w: unbalanced parentheses", ErrQueryRejected)
			}
		case t.text == ";":
			return "", fmt.Errorf("%w: more than one statement", ErrQueryRejected)
		}
		if t.kind == tokWord && i+1 < len(toks) && toks[i+1].text == "(" && sideEffectFunctions[strings.ToLower(t.text)] {
			return "", fmt.Errorf("%w: function %s is not allowed", ErrQueryRejected, strings.ToLower(t.text))
		}
	}
	if depth != 0 {
		return "", fmt.Errorf("%w: unbalanced parentheses", ErrQueryRejected)
	}
	body := 0
	if isKeyword(toks[0], "WITH") {
		if body, err = skipWithClause(toks); err != nil {
			return "", err
		}
	}
	if body >= len(toks) || !isKeyword(toks[body], "SELECT") {
		return "", fmt.Errorf("%w: statement is not a SELECT", ErrQueryRejected)
	}
	return q[toks[0].start:toks[len(toks)-1].end], nil
}

// skipWithClause walks "WITH [RECURSIVE] name [(cols)] AS [[NOT] MATERIALIZED] (...)" entries and returns the index of the statement they lead into.
func skipWithClause(toks []sqlTok) (int, error) {
	bad := fmt.Errorf("%w: malformed WITH clause", ErrQueryRejected)
	i := 1
	if i < len(toks) && isKeyword(toks[i], "RECURSIVE") {
		i++
	}
	for {
		if i >= len(toks) || toks[i].kind != tokWord && toks[i].kind != tokQuotedIdent {
			return 0, bad
		}
		i++
		if i < len(toks) && toks[i].text == "(" {
			i = closeParen(toks, i)
		}
		if i >= len(toks) || !isKeyword(toks[i], "AS") {
			return 0, bad
		}
		i++
		if i < len(toks) && isKeyword(toks[i], "NOT") {
			i++
		}
		if i < len(toks) && isKeyword(toks[i], "MATERIALIZED") {
			i++
		}
		if i >= len(toks) || toks[i].text != "(" {
			return 0, bad
		}
		i = closeParen(toks, i)
		if i < len(toks) && toks[i].text == "," {
			i++
			continue
		}
		return i, nil
	}
}

// closeParen returns the index after the parenthesis that closes toks[open].
func closeParen(toks []sqlTok, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		switch toks[i].text {
		case "(":
			if toks[i].kind == tokPunct {
				depth++
			}
		case ")":
			if toks[i].kind == tokPunct {
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
	}
	return len(toks)
}
