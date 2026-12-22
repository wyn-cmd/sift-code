package sift

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type blackboxRequestSpec struct {
	method   string
	url      string
	headers  map[string]string
	cookies  string
	body     string
	bodyType string
}

func loadBlackboxRequestFile(root, rel string) (blackboxRequestSpec, error) {
	rel = strings.TrimSpace(rel)
	abs, ok := resolveConfinedPath(root, rel)
	if !ok {
		return blackboxRequestSpec{}, fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return blackboxRequestSpec{}, err
	}
	if !info.Mode().IsRegular() {
		return blackboxRequestSpec{}, fmt.Errorf("blackbox_web: %q is not a regular file", rel)
	}
	if info.Size() > httpRequestFileMax {
		return blackboxRequestSpec{}, fmt.Errorf("blackbox_web: %q is over 2MiB", rel)
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return blackboxRequestSpec{}, err
	}
	req, err := parseHTTPRequestFile(raw)
	if err != nil {
		return blackboxRequestSpec{}, err
	}
	target := req.target
	urlStr := target
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, perr := url.Parse(target)
		if perr != nil || u.Host == "" {
			return blackboxRequestSpec{}, fmt.Errorf("blackbox_web: request file target is not a valid URL")
		}
	} else {
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		urlStr = "https://" + req.host + target
	}
	headers := map[string]string{}
	for _, h := range req.headers {
		switch h.name {
		case "host", "content-length", "connection", "transfer-encoding", "proxy-connection", "cookie":
			continue
		}
		headers[http.CanonicalHeaderKey(h.name)] = h.value
	}
	bodyType := "text"
	ct := strings.ToLower(req.header("content-type"))
	switch {
	case strings.Contains(ct, "json"):
		bodyType = "json"
	case strings.Contains(ct, "x-www-form-urlencoded"):
		bodyType = "form"
	}
	return blackboxRequestSpec{
		method: req.method, url: urlStr, headers: headers,
		cookies: req.header("cookie"), body: req.body, bodyType: bodyType,
	}, nil
}

func blackboxSpecFromArgs(root string, a blackboxArgs) (blackboxRequestSpec, error) {
	var s blackboxRequestSpec
	if strings.TrimSpace(a.RequestFile) != "" {
		loaded, err := loadBlackboxRequestFile(root, a.RequestFile)
		if err != nil {
			return blackboxRequestSpec{}, err
		}
		s = loaded
	} else {
		s = blackboxRequestSpec{headers: map[string]string{}, bodyType: a.BodyType}
	}
	if strings.TrimSpace(a.URL) != "" {
		s.url = strings.TrimSpace(a.URL)
	}
	if strings.TrimSpace(a.Method) != "" {
		s.method = strings.ToUpper(strings.TrimSpace(a.Method))
	}
	if s.method == "" {
		s.method = http.MethodGet
	}
	for k, v := range a.Headers {
		if s.headers == nil {
			s.headers = map[string]string{}
		}
		s.headers[k] = v
	}
	if a.Cookies != "" {
		s.cookies = a.Cookies
	}
	if a.Body != "" {
		s.body = a.Body
	}
	if a.BodyType != "" {
		s.bodyType = a.BodyType
	}
	if strings.TrimSpace(s.url) == "" {
		return blackboxRequestSpec{}, fmt.Errorf("blackbox_web: url or request_file is required")
	}
	return s, nil
}

func blackboxProbeCap(a blackboxArgs) int {
	maxProbes := a.MaxProbes
	if maxProbes <= 0 {
		maxProbes = 40
	}
	if maxProbes > blackboxMaxProbes {
		maxProbes = blackboxMaxProbes
	}
	return maxProbes
}

type blackboxInjectProbe struct {
	label   string
	payload string
	kind    string
	marker  string
}

var blackboxInjectProbes = []blackboxInjectProbe{
	{"reflection token", "siftbb9x", "reflect", "siftbb9x"},
	{"html context", "%3Csiftbb9x%3E", "html", "<siftbb9x>"},
	{"quote context", "%22siftbb9x%3D1", "html", `"siftbb9x=1`},
	{"template {{7*7}}", "{{7*7}}", "ssti", "49"},
	{"template ${7*7}", "${7*7}", "ssti", "49"},
	{"template <%=7*7%>", "%3C%25%3D7*7%25%3E", "ssti", "49"},
	{"template #{7*7}", "%23%7B7*7%7D", "ssti", "49"},
	{"CRLF header", "siftbb9x%0d%0aX-Sift-Probe:%20ok", "crlf", "x-sift-probe"},
	{"command $(echo)", "$(echo%20siftbb9x)", "cmd", "siftbb9x"},
	{"command ;echo", ";echo%20siftbb9x", "cmd", "siftbb9x"},
	{"command |echo", "|echo%20siftbb9x", "cmd", "siftbb9x"},
}

func blackboxClassifyInject(p blackboxInjectProbe, baseBody string, res blackboxResponse) string {
	body := string(res.Body)
	switch p.kind {
	case "reflect":
		if p.marker != "" && strings.Contains(body, p.marker) && !strings.Contains(baseBody, p.marker) {
			return "reflected"
		}
	case "html":
		if strings.Contains(body, p.marker) {
			return "reflected unescaped in HTML context"
		}
		if escaped := html.EscapeString(p.marker); strings.Contains(body, escaped) {
			return "reflected HTML-escaped"
		}
		if strings.Contains(body, "siftbb9x") && !strings.Contains(baseBody, "siftbb9x") {
			return "reflected (encoding unclear)"
		}
	case "ssti":
		if strings.Contains(body, p.marker) && !strings.Contains(baseBody, p.marker) {
			return "template expression evaluated (49 observed)"
		}
	case "crlf":
		if res.Headers[p.marker] != "" {
			return "CRLF header injected (response header observed)"
		}
		if strings.Contains(body, "X-Sift-Probe") && !strings.Contains(baseBody, "X-Sift-Probe") {
			return "CRLF header injected (body observed)"
		}
	case "cmd":
		decoded, _ := url.QueryUnescape(p.payload)
		if strings.Contains(body, "siftbb9x") && !strings.Contains(baseBody, "siftbb9x") &&
			!strings.Contains(body, decoded) && !strings.Contains(body, p.payload) {
			return "command canary executed (output marker observed)"
		}
	}
	return ""
}

func (t *blackboxWebTool) execInjectMatrix(ctx context.Context, client *http.Client, scope []string, st *blackboxState, a blackboxArgs) (string, error) {
	spec, err := blackboxSpecFromArgs(t.root, a)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	base, err := url.Parse(spec.url)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if !blackboxHostAllowed(scope, base) {
		return "", fmt.Errorf("%w: host %q is outside scope %v", ErrBlackboxScope, base.Host, scope)
	}
	param := strings.TrimSpace(a.Param)
	if param == "" {
		for k := range base.Query() {
			param = k
			break
		}
		if param == "" {
			param = "q"
		}
	}
	baseline, err := t.do(ctx, client, scope, spec.method, spec.url, spec.headers, spec.cookies, spec.body, spec.bodyType)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	t.record(st, baseline, spec.headers, spec.cookies, spec.body)
	st.InjectRuns++
	probes := blackboxInjectProbes
	if len(a.Variants) > 0 {
		probes = nil
		for _, v := range a.Variants {
			probes = append(probes, blackboxInjectProbe{label: "custom", payload: v, kind: "reflect", marker: v})
		}
	}
	maxProbes := blackboxProbeCap(a)
	testedNow, skipped := 0, 0
	var observations []string
	for _, p := range probes {
		if testedNow >= maxProbes {
			break
		}
		probeURL := blackboxWithRawQuery(base, param, p.payload)
		key := requestKey(spec.method, probeURL, spec.cookies, spec.body, spec.headers)
		if _, done := st.Tested[key]; done {
			skipped++
			continue
		}
		res, err := t.do(ctx, client, scope, spec.method, probeURL, spec.headers, spec.cookies, spec.body, spec.bodyType)
		if err != nil {
			testedNow++
			continue
		}
		t.record(st, res, spec.headers, spec.cookies, spec.body)
		st.InjectProbes++
		testedNow++
		if obs := blackboxClassifyInject(p, string(baseline.Body), res); obs != "" {
			observations = append(observations, fmt.Sprintf("- [%s] payload=%q status=%d len=%d hash=%s -> %s", p.label, p.payload, res.Status, res.Length, res.Hash, obs))
		}
	}
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "inject_matrix: param=%s probes=%d skipped_tested=%d observations=%d\n", param, testedNow, skipped, len(observations))
	for _, line := range observations {
		fmt.Fprintln(&b, line)
	}
	if len(observations) == 0 {
		fmt.Fprintln(&b, "no reflection, template evaluation, CRLF or command-canary observation")
	}
	fmt.Fprintf(&b, "coverage: %s", t.coverageLine(st))
	return b.String(), nil
}

var blackboxRedirectParams = []string{"redirect", "next", "url", "return", "returnUrl", "return_url", "dest", "destination", "continue", "target", "to", "callback", "redirect_uri", "redirect_url", "r"}

var blackboxRedirectValues = []string{"https://sift-redirect.invalid/", "//sift-redirect.invalid/", "/%5csift-redirect.invalid/"}

func blackboxLocationOutOfScope(scope []string, base *url.URL, location string) bool {
	ref, err := url.Parse(location)
	if err != nil {
		return false
	}
	abs := base.ResolveReference(ref)
	return !blackboxHostAllowed(scope, abs)
}

func (t *blackboxWebTool) execRedirectMatrix(ctx context.Context, client *http.Client, scope []string, st *blackboxState, a blackboxArgs) (string, error) {
	spec, err := blackboxSpecFromArgs(t.root, a)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	base, err := url.Parse(spec.url)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if !blackboxHostAllowed(scope, base) {
		return "", fmt.Errorf("%w: host %q is outside scope %v", ErrBlackboxScope, base.Host, scope)
	}
	params := blackboxRedirectParams
	if p := strings.TrimSpace(a.Param); p != "" {
		params = []string{p}
	}
	maxProbes := blackboxProbeCap(a)
	testedNow, skipped := 0, 0
	var observations []string
	for _, param := range params {
		for _, value := range blackboxRedirectValues {
			if testedNow >= maxProbes {
				break
			}
			probeURL := blackboxWithRawQuery(base, param, value)
			key := requestKey(spec.method, probeURL, spec.cookies, spec.body, spec.headers)
			if _, done := st.Tested[key]; done {
				skipped++
				continue
			}
			res, err := t.do(ctx, client, scope, spec.method, probeURL, spec.headers, spec.cookies, spec.body, spec.bodyType)
			if err != nil {
				testedNow++
				continue
			}
			t.record(st, res, spec.headers, spec.cookies, spec.body)
			st.RedirectProbes++
			testedNow++
			if strings.Contains(res.Location, "sift-redirect.invalid") {
				observations = append(observations, fmt.Sprintf("- param=%s payload=%q status=%d location=%q -> open redirect candidate", param, value, res.Status, res.Location))
			} else if res.Status >= 300 && res.Status < 400 && res.Location != "" && blackboxLocationOutOfScope(scope, base, res.Location) {
				observations = append(observations, fmt.Sprintf("- param=%s payload=%q status=%d location=%q -> redirect outside scope", param, value, res.Status, res.Location))
			}
		}
	}
	st.RedirectRuns++
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "redirect_matrix: params=%d probes=%d skipped_tested=%d observations=%d\n", len(params), testedNow, skipped, len(observations))
	for _, line := range observations {
		fmt.Fprintln(&b, line)
	}
	if len(observations) == 0 {
		fmt.Fprintln(&b, "no open-redirect location observed")
	}
	fmt.Fprintf(&b, "coverage: %s", t.coverageLine(st))
	return b.String(), nil
}

func blackboxIDORVariants(base *url.URL, param string, explicit []string) []string {
	if len(explicit) > 0 {
		return explicit
	}
	current := base.Query().Get(param)
	if current != "" {
		if n, err := strconv.Atoi(current); err == nil {
			raw := []string{strconv.Itoa(n - 1), strconv.Itoa(n + 1), strconv.Itoa(n + 2), "0", "1"}
			seen := map[string]bool{current: true}
			var out []string
			for _, v := range raw {
				if v != current && !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
			return out
		}
	}
	return []string{"1", "2"}
}

func (t *blackboxWebTool) execIDORMatrix(ctx context.Context, client *http.Client, scope []string, st *blackboxState, a blackboxArgs) (string, error) {
	if strings.TrimSpace(a.SecondRequestFile) == "" {
		return "", fmt.Errorf("blackbox_web: second_request_file is required for idor_matrix")
	}
	primary, err := blackboxSpecFromArgs(t.root, a)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	second, err := loadBlackboxRequestFile(t.root, a.SecondRequestFile)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	base, err := url.Parse(primary.url)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if !blackboxHostAllowed(scope, base) {
		return "", fmt.Errorf("%w: host %q is outside scope %v", ErrBlackboxScope, base.Host, scope)
	}
	param := strings.TrimSpace(a.Param)
	if param == "" {
		for k := range base.Query() {
			param = k
			break
		}
		if param == "" {
			param = "id"
		}
	}
	bHeaders := map[string]string{}
	for k, v := range primary.headers {
		bHeaders[k] = v
	}
	for k, v := range second.headers {
		bHeaders[k] = v
	}
	bCookies := second.cookies
	if bCookies == "" {
		bCookies = primary.cookies
	}
	maxProbes := blackboxProbeCap(a)
	testedNow, skipped := 0, 0
	var observations []string
	checkPair := func(label, targetURL string) {
		if testedNow+2 > maxProbes {
			return
		}
		keyA := requestKey(primary.method, targetURL, primary.cookies, primary.body, primary.headers)
		keyB := requestKey(primary.method, targetURL, bCookies, primary.body, bHeaders)
		if _, done := st.Tested[keyA]; done {
			skipped++
			return
		}
		if _, done := st.Tested[keyB]; done {
			skipped++
			return
		}
		resA, errA := t.do(ctx, client, scope, primary.method, targetURL, primary.headers, primary.cookies, primary.body, primary.bodyType)
		if errA != nil {
			testedNow++
			return
		}
		t.record(st, resA, primary.headers, primary.cookies, primary.body)
		st.IDORProbes++
		testedNow++
		resB, errB := t.do(ctx, client, scope, primary.method, targetURL, bHeaders, bCookies, primary.body, primary.bodyType)
		if errB != nil {
			testedNow++
			return
		}
		t.record(st, resB, bHeaders, bCookies, primary.body)
		st.IDORProbes++
		testedNow++
		if resA.Status < 400 && resB.sig() == resA.sig() {
			observations = append(observations, fmt.Sprintf("- %s: identity B matches identity A (status=%d len=%d hash=%s) -> possible IDOR/BOLA", label, resB.Status, resB.Length, resB.Hash))
		}
	}
	current := base.Query().Get(param)
	checkPair(fmt.Sprintf("%s=%s", param, current), primary.url)
	for _, v := range blackboxIDORVariants(base, param, a.Variants) {
		if testedNow+2 > maxProbes {
			break
		}
		checkPair(fmt.Sprintf("%s=%s", param, v), blackboxWithRawQuery(base, param, v))
	}
	st.IDORRuns++
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "idor_matrix: param=%s probes=%d skipped_tested=%d observations=%d\n", param, testedNow, skipped, len(observations))
	for _, line := range observations {
		fmt.Fprintln(&b, line)
	}
	if len(observations) == 0 {
		fmt.Fprintln(&b, "no cross-identity response match observed")
	}
	fmt.Fprintf(&b, "coverage: %s", t.coverageLine(st))
	return b.String(), nil
}
