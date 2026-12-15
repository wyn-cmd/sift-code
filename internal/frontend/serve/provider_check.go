// provider_check.go — asking a configured endpoint what it still is.
package serve

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"reasonix/internal/base/secrets"
	"reasonix/internal/contract/provider"
	"reasonix/internal/safety/redirectguard"
	"reasonix/internal/safety/typesafe"
)

const (
	modelCheckDetailRunes = 300
	modelCheckDetailScan  = 64 << 10
	modelCheckMinKeyLen   = 8
)

var ansiSequence = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)?")

// modelCheckDetail returns what the endpoint said, as one printable line. The
// order matters: control characters and whitespace fold first so they cannot
// split a credential or shift a cut, the probe key is replaced on the whole
// text, and the pattern scrub sees at most modelCheckDetailScan bytes ended on
// a word boundary, so no cut leaves part of a key visible.
func modelCheckDetail(err error, apiKey func() string) string {
	var text string
	var typeSafeErr *typesafe.HTTPError
	var auth *provider.AuthError
	var apiErr *provider.APIError
	var streamErr *provider.StreamPayloadError
	var left *redirectguard.OriginLeft
	switch {
	case errors.As(err, &left):
		text = left.Error()
	case errors.As(err, &typeSafeErr):
		text = typeSafeErr.Body
	case errors.As(err, &auth):
		text = auth.Body
	case errors.As(err, &apiErr):
		text = apiErr.Body
	case errors.As(err, &streamErr):
		text = streamErr.Message
	}
	return endpointDetail(text, apiKey)
}

// endpointDetail folds what an endpoint said into one printable, bounded line
// with the probe key and credential-shaped text removed.
func endpointDetail(text string, apiKey func() string) string {
	text = ansiSequence.ReplaceAllString(text, " ")
	text = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)), " ")
	if key := strings.TrimSpace(apiKey()); len(key) >= modelCheckMinKeyLen {
		escaped, _ := json.Marshal(key)
		for _, form := range []string{key, url.QueryEscape(key), url.PathEscape(key), strings.Trim(string(escaped), `"`)} {
			text = strings.ReplaceAll(text, form, "***")
		}
	}
	if len(text) > modelCheckDetailScan {
		text = text[:modelCheckDetailScan]
		if i := strings.LastIndexByte(text, ' '); i >= 0 {
			text = text[:i]
		}
	}
	text = secrets.RedactCredentials(text)
	if runes := []rune(text); len(runes) > modelCheckDetailRunes {
		text = string(runes[:modelCheckDetailRunes]) + "…"
	}
	return text
}
