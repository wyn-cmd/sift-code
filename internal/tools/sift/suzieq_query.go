package sift

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	// ErrSuzieQNotConfigured means [sift.suzieq] url is unset in the user config.
	ErrSuzieQNotConfigured = errors.New("SuzieQ is not configured: set url under [sift.suzieq] in the user config.toml")
	// ErrSuzieQKeyMissing means the environment variable holding the API key is unset.
	ErrSuzieQKeyMissing = errors.New("SuzieQ API key is not set in the environment or the Reasonix .env")
	// ErrSuzieQRejected means the host refused the table, verb or filters before any request.
	ErrSuzieQRejected = errors.New("request refused")
	// ErrSuzieQUnauthorized means the server rejected the API key.
	ErrSuzieQUnauthorized = errors.New("SuzieQ rejected the API key")
	// ErrSuzieQRequest means the server refused the query itself (bad filter, column or value).
	ErrSuzieQRequest = errors.New("SuzieQ refused the query")
	// ErrSuzieQUnavailable means the server could not be reached or failed.
	ErrSuzieQUnavailable = errors.New("SuzieQ server unavailable")
)

// SuzieQEndpoint is the user-configured server suzieq_query talks to. The model chooses what to ask, never where.
type SuzieQEndpoint struct {
	URL       string
	KeyEnv    string
	VerifyTLS bool
	// Key resolves the API key at call time from the credential sources.
	Key func() (string, bool)
}

const suzieqMaxBody = 16 << 20

var (
	suzieqCommon = []string{"show", "summarize", "unique", "top"}
	suzieqAssert = []string{"show", "summarize", "unique", "top", "assert"}
	suzieqTables = map[string][]string{
		"address": suzieqCommon, "arpnd": suzieqCommon, "bgp": suzieqAssert, "device": suzieqCommon,
		"devconfig": suzieqCommon, "evpnVni": suzieqAssert, "fs": suzieqCommon, "interface": suzieqAssert,
		"inventory": suzieqCommon, "lldp": suzieqCommon, "mac": suzieqCommon, "mlag": suzieqCommon,
		"namespace": suzieqCommon, "network": {"find"}, "ospf": suzieqAssert, "path": suzieqCommon,
		"route": {"show", "summarize", "unique", "top", "lpm"}, "sqPoller": suzieqCommon,
		"topology": suzieqCommon, "vlan": suzieqCommon,
	}
	suzieqFilterKey      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,39}$`)
	suzieqReservedFilter = []string{"access_token", "token", "format", "verb", "request"}
)

type suzieqQueryTool struct {
	ep     SuzieQEndpoint
	client *http.Client
}

func newSuzieQQueryTool(ep SuzieQEndpoint) *suzieqQueryTool {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if !ep.VerifyTLS {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user opted out in [sift.suzieq] verify_tls
	}
	return &suzieqQueryTool{
		ep: ep,
		client: &http.Client{
			Transport: transport,
			// The key travels in a header Go would forward on a redirect.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (t *suzieqQueryTool) Name() string { return "suzieq_query" }
func (t *suzieqQueryTool) Description() string {
	return "Read multi-vendor network operational state from the configured SuzieQ server (REST API, GET only). Tables: device, interface, bgp, ospf, route, mac, arpnd, lldp, vlan, evpnVni, mlag, address, fs, inventory, topology, path, namespace, sqPoller, devconfig, network. Verbs: show, summarize, unique, top; assert for bgp/ospf/interface/evpnVni; lpm for route; find for network. Filters are SuzieQ query parameters, e.g. {\"hostname\":[\"leaf01\"],\"state\":\"NotEstd\",\"columns\":[\"hostname\",\"peer\",\"state\"]}."
}
func (t *suzieqQueryTool) ReadOnly() bool { return true }
func (t *suzieqQueryTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["table"],
  "properties": {
    "table": { "type": "string", "description": "SuzieQ table, e.g. bgp, interface, route, mac, device." },
    "verb": { "type": "string", "description": "show (default), summarize, unique, top, assert, lpm or find, as the table allows." },
    "filters": { "type": "object", "description": "SuzieQ query parameters: namespace, hostname, columns, view, start_time, end_time, query_str, and table-specific ones (state, vrf, peer, prefix, address, ifname, macaddr, src, dest, ...). Values are strings or lists of strings." },
    "max_rows": { "type": "integer", "description": "Rows to return (default 200, max 1000)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 30, max 120)." }
  }
}`)
}

func (t *suzieqQueryTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Table      string                     `json:"table"`
		Verb       string                     `json:"verb"`
		Filters    map[string]json.RawMessage `json:"filters"`
		MaxRows    int                        `json:"max_rows"`
		TimeoutSec int                        `json:"timeout_sec"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("suzieq_query: invalid args: %w", err)
	}
	target, err := t.requestURL(args.Table, args.Verb, args.Filters)
	if err != nil {
		return "", fmt.Errorf("suzieq_query: %w", err)
	}
	var key string
	ok := false
	if t.ep.Key != nil {
		key, ok = t.ep.Key()
	}
	if !ok || key == "" {
		return "", fmt.Errorf("suzieq_query: %w: %s", ErrSuzieQKeyMissing, t.ep.KeyEnv)
	}
	timeout := clampTimeout(args.TimeoutSec, 30, 120)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return "", fmt.Errorf("suzieq_query: %w: %w", ErrSuzieQUnavailable, err)
	}
	req.Header.Set("access_token", key)
	req.Header.Set("Accept", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("suzieq_query: %w: no answer within %s", ErrSuzieQUnavailable, timeout)
		}
		return "", fmt.Errorf("suzieq_query: %w: %s", ErrSuzieQUnavailable, redactKey(err.Error(), key))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, suzieqMaxBody+1))
	if err != nil {
		return "", fmt.Errorf("suzieq_query: %w: reading response: %w", ErrSuzieQUnavailable, err)
	}
	if err := suzieqStatusError(resp.StatusCode, body); err != nil {
		return "", fmt.Errorf("suzieq_query: %w", err)
	}
	if len(body) > suzieqMaxBody {
		return "", fmt.Errorf("suzieq_query: %w: response exceeded 16MB; add filters or columns", ErrSuzieQRequest)
	}
	cols, rows, err := parseJSONRows(suzieqSummaryRows(body))
	if err != nil {
		return "", fmt.Errorf("suzieq_query: %w: unparsable response: %w", ErrSuzieQUnavailable, err)
	}
	if len(cols) == 1 && cols[0] == "error" && len(rows) > 0 {
		return "", fmt.Errorf("suzieq_query: %w: %s", ErrSuzieQRequest, rows[0][0])
	}
	verb := args.Verb
	if verb == "" {
		verb = "show"
	}
	return capRender(renderRows("suzieq_query "+args.Table+" "+verb, cols, rows, clampCount(args.MaxRows, 200, 1000))), nil
}

// suzieqSummaryRows turns summarize's {namespace: {metric: value}} object into
// one row per namespace; every other verb already answers with a row array.
func suzieqSummaryRows(body []byte) []byte {
	var byNS map[string]json.RawMessage
	if json.Unmarshal(body, &byNS) != nil || len(byNS) == 0 {
		return body
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return body
	}
	out := []byte{'['}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return body
		}
		var metrics json.RawMessage
		if dec.Decode(&metrics) != nil {
			return body
		}
		metrics = bytes.TrimSpace(metrics)
		if len(metrics) < 2 || metrics[0] != '{' {
			return body
		}
		ns, _ := json.Marshal(tok)
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(append([]byte(nil), out...), `{"namespace":`...)
		out = append(out, ns...)
		if inner := bytes.TrimSpace(metrics[1 : len(metrics)-1]); len(inner) > 0 {
			out = append(append(out, ','), inner...)
		}
		out = append(out, '}')
	}
	return append(out, ']')
}

// requestURL validates table, verb and filters and builds the GET URL.
func (t *suzieqQueryTool) requestURL(table, verb string, filters map[string]json.RawMessage) (string, error) {
	if strings.TrimSpace(t.ep.URL) == "" {
		return "", ErrSuzieQNotConfigured
	}
	base, err := url.Parse(strings.TrimRight(t.ep.URL, "/"))
	if err != nil || base.Scheme != "https" && base.Scheme != "http" || base.Host == "" {
		return "", fmt.Errorf("%w: [sift.suzieq] url %q is not an http(s) URL", ErrSuzieQNotConfigured, t.ep.URL)
	}
	if verb == "" {
		verb = "show"
	}
	verbs, ok := suzieqTables[table]
	if !ok {
		return "", fmt.Errorf("%w: unknown table %q", ErrSuzieQRejected, table)
	}
	if !slices.Contains(verbs, verb) {
		return "", fmt.Errorf("%w: table %s supports verbs %v, not %q", ErrSuzieQRejected, table, verbs, verb)
	}
	q, err := suzieqFilters(filters)
	if err != nil {
		return "", err
	}
	u := base.JoinPath("api", "v2", table, verb)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func suzieqFilters(filters map[string]json.RawMessage) (url.Values, error) {
	if len(filters) > 20 {
		return nil, fmt.Errorf("%w: at most 20 filters", ErrSuzieQRejected)
	}
	q := url.Values{}
	keys := make([]string, 0, len(filters))
	for k := range filters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !suzieqFilterKey.MatchString(k) || slices.Contains(suzieqReservedFilter, k) {
			return nil, fmt.Errorf("%w: filter name %q is not allowed", ErrSuzieQRejected, k)
		}
		values, err := filterValues(filters[k])
		if err != nil || len(values) == 0 || len(values) > 50 {
			return nil, fmt.Errorf("%w: filter %s needs 1-50 string, number or boolean values", ErrSuzieQRejected, k)
		}
		for _, v := range values {
			if len(v) > 512 {
				return nil, fmt.Errorf("%w: filter %s value longer than 512 bytes", ErrSuzieQRejected, k)
			}
			q.Add(k, v)
		}
	}
	return q, nil
}

func filterValues(raw json.RawMessage) ([]string, error) {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		list = []json.RawMessage{raw}
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		var v any
		dec := json.NewDecoder(strings.NewReader(string(item)))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case json.Number:
			out = append(out, x.String())
		case bool:
			out = append(out, fmt.Sprint(x))
		default:
			return nil, fmt.Errorf("unsupported value %s", item)
		}
	}
	return out, nil
}

// suzieqStatusError classifies a non-200 answer where FastAPI puts its reason in "detail".
func suzieqStatusError(status int, body []byte) error {
	if status == http.StatusOK {
		return nil
	}
	var detail struct {
		Detail json.RawMessage `json:"detail"`
	}
	reason := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &detail) == nil && len(detail.Detail) > 0 {
		reason = string(detail.Detail)
	}
	if len(reason) > 512 {
		reason = reason[:512] + "..."
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%w (HTTP %d)", ErrSuzieQUnauthorized, status)
	case status >= 300 && status < 400:
		return fmt.Errorf("%w: HTTP %d redirect refused; set [sift.suzieq] url to the final address", ErrSuzieQUnavailable, status)
	case status >= 400 && status < 500:
		return fmt.Errorf("%w (HTTP %d): %s", ErrSuzieQRequest, status, reason)
	default:
		return fmt.Errorf("%w (HTTP %d): %s", ErrSuzieQUnavailable, status, reason)
	}
}

func redactKey(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "[REDACTED]")
}
