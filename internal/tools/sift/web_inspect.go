package sift

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

// ErrWebInspectRejected means the offline input could not be parsed or was refused.
var ErrWebInspectRejected = errors.New("web_inspect input rejected")

const (
	webInspectInputMax = 1 << 20
	webInspectFindMax  = 40
)

type webInspectTool struct{ root string }

func newWebInspectTool(root string) *webInspectTool { return &webInspectTool{root: root} }

func (*webInspectTool) Name() string   { return "web_inspect" }
func (*webInspectTool) ReadOnly() bool { return true }
func (*webInspectTool) Description() string {
	return "Offline web artifact analysis without network access: action=graphql parses an introspection JSON and lists query/mutation fields with IDOR-shaped candidates and sample queries; action=oauth_callback audits an OAuth/OIDC callback URL (and optional initial authorization URL) for state, nonce, PKCE, redirect_uri and token-in-fragment issues; action=cookie audits Set-Cookie/Cookie values for flags, entropy, framework names and embedded JWT/base64. Supply input inline or path (workspace-relative file). Read-only; findings are leads, not live proof."
}
func (*webInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["graphql", "oauth_callback", "cookie"] },
    "input": { "type": "string", "description": "Inline JSON, URL, or Cookie/Set-Cookie header." },
    "path": { "type": "string", "description": "Workspace-relative file holding the input." },
    "initial_url": { "type": "string", "description": "For oauth_callback: the authorization request URL that preceded the callback." },
    "public_client": { "type": "boolean", "description": "For oauth_callback: whether this is a public/native/SPA client where PKCE is expected." }
  }
}`)
}

type webInspectArgs struct {
	Action       string `json:"action"`
	Input        string `json:"input"`
	Path         string `json:"path"`
	InitialURL   string `json:"initial_url"`
	PublicClient bool   `json:"public_client"`
}

func (t *webInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var a webInspectArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("web_inspect: invalid args: %w", err)
	}
	input := a.Input
	if strings.TrimSpace(a.Path) != "" {
		abs, _, err := resolveRealConfinedPath(t.root, a.Path)
		if err != nil {
			return "", fmt.Errorf("web_inspect: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %q is not a regular workspace file", ErrWebInspectRejected, a.Path)
		}
		if info.Size() > webInspectInputMax {
			return "", fmt.Errorf("%w: %q exceeds %d bytes", ErrWebInspectRejected, a.Path, webInspectInputMax)
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return "", fmt.Errorf("web_inspect: %w", err)
		}
		input = string(data)
	}
	if len(input) > webInspectInputMax {
		return "", fmt.Errorf("%w: input exceeds %d bytes", ErrWebInspectRejected, webInspectInputMax)
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "graphql":
		return inspectGraphQL(input)
	case "oauth_callback":
		return inspectOAuthCallback(strings.TrimSpace(input), strings.TrimSpace(a.InitialURL), a.PublicClient)
	case "cookie":
		return inspectCookie(strings.TrimSpace(input))
	default:
		return "", fmt.Errorf("%w: action must be graphql, oauth_callback, or cookie", ErrWebInspectRejected)
	}
}

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

func (r *gqlTypeRef) baseName() string {
	for r != nil {
		if r.Name != "" {
			return r.Name
		}
		r = r.OfType
	}
	return ""
}

func (r *gqlTypeRef) baseKind() string {
	for r != nil {
		if r.Kind != "" {
			return r.Kind
		}
		r = r.OfType
	}
	return ""
}

type gqlInputValue struct {
	Name string      `json:"name"`
	Type *gqlTypeRef `json:"type"`
}

type gqlField struct {
	Name string          `json:"name"`
	Args []gqlInputValue `json:"args"`
	Type *gqlTypeRef     `json:"type"`
}

type gqlType struct {
	Kind   string     `json:"kind"`
	Name   string     `json:"name"`
	Fields []gqlField `json:"fields"`
}

type gqlSchema struct {
	QueryType *struct {
		Name string `json:"name"`
	} `json:"queryType"`
	MutationType *struct {
		Name string `json:"name"`
	} `json:"mutationType"`
	Types []gqlType `json:"types"`
}

type gqlEnvelope struct {
	Data *struct {
		Schema *gqlSchema `json:"__schema"`
	} `json:"data"`
	Schema *gqlSchema `json:"__schema"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

var graphqlCandidateName = regexp.MustCompile(`(?i)(user|account|order|document|profile|admin|member|invoice|payment|tenant|resource|file|message|role|token|session)`)
var graphqlIDArg = regexp.MustCompile(`(?i)^(id|uid|uuid|.*_id|.*Id)$`)

func inspectGraphQL(input string) (string, error) {
	if strings.TrimSpace(input) == "" {
		return "", fmt.Errorf("%w: graphql input is empty", ErrWebInspectRejected)
	}
	var env gqlEnvelope
	if err := json.Unmarshal([]byte(input), &env); err != nil {
		return "", fmt.Errorf("%w: invalid introspection JSON: %v", ErrWebInspectRejected, err)
	}
	schema := env.Schema
	if env.Data != nil && env.Data.Schema != nil {
		schema = env.Data.Schema
	}
	if schema == nil {
		if len(env.Errors) > 0 {
			return "", fmt.Errorf("%w: introspection returned errors: %s", ErrWebInspectRejected, env.Errors[0].Message)
		}
		return "", fmt.Errorf("%w: no __schema found", ErrWebInspectRejected)
	}
	queryName, mutationName := "Query", "Mutation"
	if schema.QueryType != nil && schema.QueryType.Name != "" {
		queryName = schema.QueryType.Name
	}
	if schema.MutationType != nil && schema.MutationType.Name != "" {
		mutationName = schema.MutationType.Name
	}
	types := map[string]gqlType{}
	for _, t := range schema.Types {
		types[t.Name] = t
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GraphQL introspection: query=%s mutation=%s types=%d\n", queryName, mutationName, len(schema.Types))
	type candidate struct {
		label   string
		field   string
		args    string
		quality int
	}
	var candidates []candidate
	roots := []struct {
		label, typeName string
	}{{"query", queryName}, {"mutation", mutationName}}
	for _, root := range roots {
		t, ok := types[root.typeName]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%s fields (%d):\n", root.label, len(t.Fields))
		for _, f := range t.Fields {
			args := make([]string, 0, len(f.Args))
			score := 0
			for _, arg := range f.Args {
				tn := arg.Type.baseName()
				tag := arg.Name
				if tn != "" {
					tag += ":" + tn
				}
				args = append(args, tag)
				if graphqlIDArg.MatchString(arg.Name) {
					score += 2
				}
			}
			fmt.Fprintf(&b, "- %s(%s) -> %s\n", f.Name, strings.Join(args, ", "), f.Type.baseName())
			named := graphqlCandidateName.MatchString(f.Name)
			if named || score > 0 {
				if named {
					score++
				}
				candidates = append(candidates, candidate{
					label: root.label, field: f.Name, args: sampleGraphQLArgs(f), quality: score,
				})
			}
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].quality != candidates[j].quality {
			return candidates[i].quality > candidates[j].quality
		}
		return candidates[i].field < candidates[j].field
	})
	fmt.Fprintf(&b, "\nIDOR-shaped candidates (%d; leads, not findings):\n", len(candidates))
	for i, c := range candidates {
		if i >= webInspectFindMax {
			fmt.Fprintf(&b, "... %d more\n", len(candidates)-webInspectFindMax)
			break
		}
		fmt.Fprintf(&b, "- %s.%s\n", c.label, c.field)
		fmt.Fprintf(&b, "  sample: %s { %s(%s) { __typename } }\n", c.label, c.field, c.args)
	}
	return b.String(), nil
}

func sampleGraphQLArgs(f gqlField) string {
	parts := make([]string, 0, len(f.Args))
	for _, arg := range f.Args {
		var val string
		switch arg.Type.baseKind() {
		case "INT":
			val = "1"
		case "FLOAT":
			val = "1.0"
		case "BOOLEAN":
			val = "true"
		default:
			val = `"1"`
		}
		parts = append(parts, arg.Name+": "+val)
	}
	return strings.Join(parts, ", ")
}

func inspectOAuthCallback(callbackURL, initialURL string, publicClient bool) (string, error) {
	cb, err := url.Parse(callbackURL)
	if err != nil || cb.Scheme == "" || cb.Host == "" {
		return "", fmt.Errorf("%w: callback URL must be an absolute URL", ErrWebInspectRejected)
	}
	q := cb.Query()
	var findings []string
	add := func(sev, check, msg string) {
		findings = append(findings, fmt.Sprintf("[%s] %s: %s", sev, check, msg))
	}
	if cb.Fragment != "" {
		frag, _ := url.ParseQuery(cb.Fragment)
		if frag.Get("code") != "" || frag.Get("access_token") != "" || frag.Get("id_token") != "" {
			add("medium", "fragment-token", "authorization code or token appears in the URL fragment; fragments are readable by page JavaScript and retained in browser history")
		}
	}
	if q.Get("error") != "" {
		add("info", "error-response", "callback carries error="+oneLine(q.Get("error"), 80))
	}
	if strings.TrimSpace(q.Get("state")) == "" {
		add("medium", "state", "callback has no state parameter (login CSRF / response fixation risk)")
	} else if len(q.Get("state")) < 8 {
		add("low", "state-entropy", "state is shorter than 8 characters and may be guessable")
	}
	if initialURL != "" {
		init, err := url.Parse(initialURL)
		if err != nil || init.Scheme == "" || init.Host == "" {
			add("info", "initial-url", "initial authorization URL is not an absolute URL and was skipped")
		} else {
			iq := init.Query()
			if strings.TrimSpace(iq.Get("state")) == "" {
				add("medium", "state-request", "authorization request has no state parameter")
			}
			if strings.TrimSpace(iq.Get("nonce")) == "" && (strings.Contains(iq.Get("response_type"), "id_token") || q.Get("id_token") != "") {
				add("medium", "nonce", "OIDC request/callback uses an id_token without a nonce")
			}
			if publicClient && iq.Get("response_type") == "code" && strings.TrimSpace(iq.Get("code_challenge")) == "" {
				add("medium", "pkce", "public client uses authorization code flow without code_challenge (PKCE)")
			}
			if ru := iq.Get("redirect_uri"); ru != "" {
				parsed, err := url.Parse(ru)
				if err != nil || parsed.Host != cb.Host || parsed.Path != cb.Path {
					add("high", "redirect-uri", "callback URL does not match the authorization request's redirect_uri")
				}
			}
			if sc := iq.Get("scope"); q.Get("id_token") != "" && !strings.Contains(" "+sc+" ", " openid ") {
				add("low", "scope", "id_token returned without an openid scope in the authorization request")
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "OAuth/OIDC callback audit: %s\n", cb.Redacted())
	if len(findings) == 0 {
		b.WriteString("no offline issues found in the supplied URLs\n")
	} else {
		for _, f := range findings {
			b.WriteString(f + "\n")
		}
	}
	b.WriteString("limits: offline URL inspection only; response_mode, server-side redirect_uri allowlists, state binding and token validation must be tested live.\n")
	return b.String(), nil
}

type cookieReport struct {
	name, value string
	attrs       map[string]string
}

var cookieSecretName = regexp.MustCompile(`(?i)(sess|session|sid|auth|token|jwt|csrf|xsrf|connect\.sid|jsessionid|phpsessid|remember)`)

func inspectCookie(input string) (string, error) {
	cookies, setCookie, err := parseCookies(input)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, c := range cookies {
		writeCookieReport(&b, c, setCookie)
	}
	b.WriteString("limits: offline cookie inspection only; cookie scope, path, expiry and server-side session handling need live testing.\n")
	return b.String(), nil
}

func parseCookies(input string) ([]cookieReport, bool, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, false, fmt.Errorf("%w: cookie input is empty", ErrWebInspectRejected)
	}
	setCookie := false
	if i := strings.IndexByte(input, ':'); i > 0 && !strings.Contains(input[:i], "=") {
		head := strings.ToLower(strings.TrimSpace(input[:i]))
		if head == "set-cookie" || head == "cookie" {
			setCookie = head == "set-cookie"
			input = strings.TrimSpace(input[i+1:])
		}
	}
	if cookieHasTrailingAttrs(input) {
		setCookie = true
	}
	var cookies []cookieReport
	seen := map[string]bool{}
	for _, seg := range strings.Split(input, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if k, v, ok := strings.Cut(seg, "="); ok {
			key := strings.ToLower(strings.TrimSpace(k))
			if len(cookies) > 0 && (isCookieAttr(key) || (setCookie && key == "expires")) {
				cookies[len(cookies)-1].attrs[key] = strings.TrimSpace(v)
				continue
			}
			addCookieReport(&cookies, seen, seg)
			continue
		}
		if len(cookies) > 0 && setCookie {
			cookies[len(cookies)-1].attrs[strings.ToLower(seg)] = ""
		}
	}
	if len(cookies) == 0 {
		return nil, setCookie, fmt.Errorf("%w: no name=value cookie found", ErrWebInspectRejected)
	}
	return cookies, setCookie, nil
}

func cookieHasTrailingAttrs(input string) bool {
	if !strings.Contains(input, ";") || strings.Contains(strings.ToLower(input), "cookie:") {
		return false
	}
	parts := strings.Split(input, ";")
	if len(parts) < 2 {
		return false
	}
	first := strings.ToLower(strings.TrimSpace(parts[1]))
	return isCookieAttr(first) || strings.HasPrefix(first, "expires=")
}

func addCookieReport(cookies *[]cookieReport, seen map[string]bool, part string) {
	part = strings.TrimSpace(part)
	name, value, ok := strings.Cut(part, "=")
	if !ok || strings.TrimSpace(name) == "" {
		return
	}
	name = strings.TrimSpace(name)
	key := strings.ToLower(name)
	if seen[key] {
		return
	}
	seen[key] = true
	*cookies = append(*cookies, cookieReport{name: name, value: value, attrs: map[string]string{}})
}

func writeCookieReport(b *strings.Builder, c cookieReport, setCookie bool) {
	entropy := valueEntropyBits(c.value)
	fmt.Fprintf(b, "cookie %q: value_len=%d entropy=%.1f bits", c.name, len(c.value), entropy)
	if setCookie {
		writeCookieFlags(b, c)
	}
	b.WriteString("\n")
	if setCookie {
		writeSetCookieFindings(b, c)
	} else {
		b.WriteString("  (Cookie request header: Secure/HttpOnly/SameSite attributes are not present to inspect; use a Set-Cookie value)\n")
	}
	if cookieSecretName.MatchString(c.name) && entropy < 64 {
		b.WriteString("  [medium] session-like cookie has low entropy (may be guessable or a fixed value)\n")
	}
	writeCookieValueHint(b, c.value)
}

func writeCookieFlags(b *strings.Builder, c cookieReport) {
	if hasCookieAttr(c, "secure") {
		b.WriteString(" Secure")
	}
	if hasCookieAttr(c, "httponly") {
		b.WriteString(" HttpOnly")
	}
	if ss := c.attrs["samesite"]; ss != "" {
		b.WriteString(" SameSite=" + ss)
	}
}

func writeSetCookieFindings(b *strings.Builder, c cookieReport) {
	if !hasCookieAttr(c, "secure") {
		b.WriteString("  [medium] missing Secure attribute\n")
	}
	if !hasCookieAttr(c, "httponly") {
		b.WriteString("  [medium] missing HttpOnly attribute\n")
	}
	ss := c.attrs["samesite"]
	if ss == "" {
		b.WriteString("  [low] SameSite not set\n")
	} else if strings.EqualFold(ss, "none") && !hasCookieAttr(c, "secure") {
		b.WriteString("  [high] SameSite=None without Secure is rejected or unsafe in modern browsers\n")
	}
}

func hasCookieAttr(c cookieReport, key string) bool {
	_, ok := c.attrs[key]
	return ok
}

func writeCookieValueHint(b *strings.Builder, value string) {
	if looksLikeJWT(value) {
		b.WriteString("  [info] value looks like a JWT; inspect offline with jwt_inspect\n")
		return
	}
	if decoded, ok := looksLikeBase64JSON(value); ok {
		fmt.Fprintf(b, "  [info] value decodes as base64 JSON (%d bytes); inspect for exposed claims\n", len(decoded))
	}
}

func isCookieAttr(k string) bool {
	switch k {
	case "secure", "httponly", "samesite", "path", "domain", "expires", "max-age", "priority", "partitioned":
		return true
	}
	return false
}

func valueEntropyBits(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h * n
}

func looksLikeJWT(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	head, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return false
	}
	var hdr map[string]any
	return json.Unmarshal(head, &hdr) == nil && hdr["alg"] != nil
}

func looksLikeBase64JSON(v string) ([]byte, bool) {
	if len(v) < 8 || strings.ContainsAny(v, " \t\r\n") {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		dec, err := enc.DecodeString(v)
		if err != nil || len(dec) < 2 || dec[0] != '{' {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(dec, &obj) == nil {
			return dec, true
		}
	}
	return nil, false
}
