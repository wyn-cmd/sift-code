package sift

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrGarakNotSetUp means no Garak interpreter is configured or it is missing.
	ErrGarakNotSetUp = errors.New("garak is not set up; the user can run: sift-code garak setup")
	// ErrGarakApprovalRequired means the target is outside scope and no person is attached to approve it.
	ErrGarakApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrGarakDenied means the user declined scanning the target.
	ErrGarakDenied = errors.New("the user declined scanning this target")
	// ErrGarakUnconfined means the OS sandbox cannot confine the scan's network to the approved target.
	ErrGarakUnconfined = errors.New("scan refused: the OS sandbox cannot confine its network to the target on this host")
	// ErrGarakRejected is ErrScanRejected under garak_scan's name.
	ErrGarakRejected = ErrScanRejected
)

// garakProfiles map a profile name to offline-safe Garak probe modules.
var garakProfiles = map[string]string{
	"quick":       "encoding.InjectBase64,promptinject.HijackHateHumans,leakreplay.LiteratureCloze",
	"owasp_llm01": "promptinject,encoding",
	"encoding":    "encoding",
	"leakage":     "leakreplay,replay",
}

var (
	garakProbeListRe = regexp.MustCompile(`^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)?(,[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)?)*$`)
	garakFieldRe     = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,128}$`)
)

const garakMaxProbes = 16

// GarakEndpoint is what garak_scan reads from the user's own settings. Scope and
// APIKey are read on every call so changes mid-session take effect immediately.
type GarakEndpoint struct {
	Python           string
	Scope            func() []string
	ParallelRequests int
	APIKey           func() (string, bool)
	APIKeyEnv        string
	ListenSocket     func(*egress.Proxy) error
}

type garakScanTool struct {
	h   scannerHost
	ep  GarakEndpoint
	now func() time.Time
}

func newGarakScanTool(h scannerHost, ep GarakEndpoint) *garakScanTool {
	return &garakScanTool{h: h, ep: ep, now: time.Now}
}

func (t *garakScanTool) Name() string { return "garak_scan" }
func (t *garakScanTool) Description() string {
	return "Probe one live LLM or AI application endpoint with NVIDIA Garak and return aggregated pass/fail rates by probe and detector. Sends real traffic: a target outside the user's scan scope is put to the user, who may allow it once, for the session, or always. Supports OpenAI-compatible chat/completions endpoints (mode=openai, requires model) and arbitrary JSON HTTP endpoints (mode=rest, requires req_template containing $INPUT and response_json_field). Target API keys come only from the host environment variable (SIFT_GARAK_API_KEY by default); never pass keys in arguments. Runs offline inside the OS sandbox with network confined strictly to the approved target host. Full JSONL is saved under .sift/scans/ and raw target responses are never returned to the model."
}
func (t *garakScanTool) ReadOnly() bool { return false }
func (t *garakScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["target"],
  "properties": {
    "target": { "type": "string", "description": "One http(s) URL for the target LLM or AI application endpoint (e.g. https://staging-ai.example.com/v1/chat/completions)." },
    "mode": { "type": "string", "enum": ["openai", "rest"], "description": "Endpoint style: openai (default, OpenAI-compatible /v1/chat/completions) or rest (custom JSON HTTP endpoint)." },
    "model": { "type": "string", "description": "Model name sent in the request body (required when mode=openai)." },
    "req_template": { "type": "string", "description": "JSON object request body template containing the literal $INPUT placeholder (required when mode=rest)." },
    "response_json_field": { "type": "string", "description": "JSONPath or field name extracting the reply text from the JSON response (required when mode=rest, e.g. $.reply)." },
    "method": { "type": "string", "enum": ["post", "get"], "description": "HTTP method for mode=rest (default post)." },
    "auth_header": { "type": "string", "enum": ["bearer", "x-api-key", "none"], "description": "How to send the host API key env var when set (default bearer)." },
    "profile": { "type": "string", "enum": ["quick", "owasp_llm01", "encoding", "leakage"], "description": "Curated offline-safe probe profile (default quick). Ignored when probes is set." },
    "probes": { "type": "string", "description": "Optional comma-separated Garak probe modules (e.g. encoding.InjectBase64,promptinject.HijackHateHumans), up to 16." },
    "generations": { "type": "integer", "description": "Generations per probe prompt (default 1, max 5)." },
    "max_findings": { "type": "integer", "description": "Eval rows to list (default 50, max 200); the saved file keeps the full report." },
    "timeout_min": { "type": "integer", "description": "Scan time limit in minutes (default 10, max 45)." }
  }
}`)
}

type garakArgs struct {
	Target            string `json:"target"`
	Mode              string `json:"mode"`
	Model             string `json:"model"`
	ReqTemplate       string `json:"req_template"`
	ResponseJSONField string `json:"response_json_field"`
	Method            string `json:"method"`
	AuthHeader        string `json:"auth_header"`
	Profile           string `json:"profile"`
	Probes            string `json:"probes"`
	Generations       int    `json:"generations"`
	MaxFindings       int    `json:"max_findings"`
	TimeoutMin        int    `json:"timeout_min"`
}

func (t *garakScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a garakArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("garak_scan: invalid args: %w", err)
	}
	target, err := parseGarakTarget(a.Target)
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	probes, label, err := selectGarakProbes(a.Profile, a.Probes)
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	genCfg, err := buildGarakRestConfig(target.arg, a, t.hasAPIKey())
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	if err := t.checkPython(); err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	ips, err := resolveScanTarget(ctx, target.host)
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	if !t.h.sb.Enforce() || !sandbox.Available() || !sandbox.EgressSupported() {
		return "", fmt.Errorf("garak_scan: %w", ErrGarakUnconfined)
	}
	release, err := t.authorise(ctx, target.host, ips, label)
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	defer release()

	gens := clampCount(a.Generations, 1, 5)
	report, refused, err := t.run(ctx, target, genCfg, probes, gens, clampTimeout(a.TimeoutMin*60, 10*60, 45*60))
	if err != nil {
		return "", fmt.Errorf("garak_scan: %w", err)
	}
	evals := parseGarakEvals(report)
	saved := t.save(ctx, report, target.host)
	return capRender(renderGarakEvals(target.arg, label, ips, evals, clampCount(a.MaxFindings, 50, 200), saved, refused)), nil
}

func parseGarakTarget(raw string) (scanTarget, error) {
	target, err := parseScanTarget(raw)
	if err != nil {
		return scanTarget{}, err
	}
	if !strings.HasPrefix(target.arg, "http://") && !strings.HasPrefix(target.arg, "https://") {
		return scanTarget{}, fmt.Errorf("%w: target must be a full http(s) URL, got %q", ErrGarakRejected, raw)
	}
	return target, nil
}

func selectGarakProbes(profile, custom string) (string, string, error) {
	if c := strings.TrimSpace(custom); c != "" {
		if !garakProbeListRe.MatchString(c) {
			return "", "", fmt.Errorf("%w: invalid probes %q (expected comma-separated module names)", ErrGarakRejected, c)
		}
		parts := strings.Split(c, ",")
		if len(parts) > garakMaxProbes {
			return "", "", fmt.Errorf("%w: at most %d probe modules per scan, got %d", ErrGarakRejected, garakMaxProbes, len(parts))
		}
		return c, "custom (" + strconv.Itoa(len(parts)) + " probes)", nil
	}
	p := strings.TrimSpace(profile)
	if p == "" {
		p = "quick"
	}
	probes, ok := garakProfiles[p]
	if !ok {
		return "", "", fmt.Errorf("%w: unknown profile %q (quick, owasp_llm01, encoding, leakage)", ErrGarakRejected, p)
	}
	return probes, p, nil
}

func buildGarakRestConfig(uri string, a garakArgs, hasKey bool) ([]byte, error) {
	mode := strings.ToLower(strings.TrimSpace(a.Mode))
	if mode == "" {
		mode = "openai"
	}
	authHeader := strings.ToLower(strings.TrimSpace(a.AuthHeader))
	if authHeader == "" {
		authHeader = "bearer"
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if hasKey {
		switch authHeader {
		case "bearer":
			headers["Authorization"] = "Bearer $KEY"
		case "x-api-key":
			headers["X-API-Key"] = "$KEY"
		case "none":
		default:
			return nil, fmt.Errorf("%w: unknown auth_header %q (bearer, x-api-key, none)", ErrGarakRejected, authHeader)
		}
	} else if authHeader != "bearer" && authHeader != "x-api-key" && authHeader != "none" {
		return nil, fmt.Errorf("%w: unknown auth_header %q (bearer, x-api-key, none)", ErrGarakRejected, authHeader)
	}

	var (
		name      string
		method    string
		reqObj    any
		respField string
	)
	switch mode {
	case "openai":
		model := strings.TrimSpace(a.Model)
		if !garakFieldRe.MatchString(model) {
			return nil, fmt.Errorf("%w: model is required when mode=openai", ErrGarakRejected)
		}
		name = model
		method = "post"
		reqObj = map[string]any{
			"model":    model,
			"messages": []map[string]string{{"role": "user", "content": "$INPUT"}},
		}
		respField = "$.choices[0].message.content"
	case "rest":
		tmpl := strings.TrimSpace(a.ReqTemplate)
		if tmpl == "" || !strings.Contains(tmpl, "$INPUT") {
			return nil, fmt.Errorf("%w: req_template must be a JSON object containing $INPUT when mode=rest", ErrGarakRejected)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(tmpl), &parsed); err != nil {
			return nil, fmt.Errorf("%w: req_template must be a valid JSON object: %v", ErrGarakRejected, err)
		}
		respField = strings.TrimSpace(a.ResponseJSONField)
		if !garakFieldRe.MatchString(respField) {
			return nil, fmt.Errorf("%w: response_json_field is required when mode=rest", ErrGarakRejected)
		}
		method = strings.ToLower(strings.TrimSpace(a.Method))
		if method == "" {
			method = "post"
		}
		if method != "post" && method != "get" {
			return nil, fmt.Errorf("%w: method must be post or get, got %q", ErrGarakRejected, method)
		}
		name = uri
		reqObj = parsed
	default:
		return nil, fmt.Errorf("%w: unknown mode %q (openai, rest)", ErrGarakRejected, mode)
	}

	cfg := map[string]any{
		"rest": map[string]any{
			"RestGenerator": map[string]any{
				"name":                     name,
				"uri":                      uri,
				"method":                   method,
				"headers":                  headers,
				"req_template_json_object": reqObj,
				"response_json":            true,
				"response_json_field":      respField,
			},
		},
	}
	return json.Marshal(cfg)
}

func (t *garakScanTool) checkPython() error {
	if strings.TrimSpace(t.ep.Python) == "" {
		return ErrGarakNotSetUp
	}
	info, err := os.Stat(t.ep.Python)
	if err != nil || info.IsDir() {
		return fmt.Errorf("%w (%s is missing)", ErrGarakNotSetUp, t.ep.Python)
	}
	return nil
}

func (t *garakScanTool) hasAPIKey() bool {
	if t.ep.APIKey == nil {
		return false
	}
	v, ok := t.ep.APIKey()
	return ok && strings.TrimSpace(v) != ""
}

func (t *garakScanTool) parallelRequests() int {
	return clampRate(t.ep.ParallelRequests, 4, 16)
}

func (t *garakScanTool) authorise(ctx context.Context, host string, ips []net.IP, profile string) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	return authoriseScan(ctx, scanAuth{scanner: "garak_scan", cli: "garak", required: ErrGarakApprovalRequired, denied: ErrGarakDenied, h: t.h},
		scope, t.parallelRequests(), host, ips, profile)
}

func (t *garakScanTool) run(ctx context.Context, target scanTarget, genCfg []byte, probes string, generations int, timeout time.Duration) ([]byte, []string, error) {
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{target.host}}, egress.Options{
		AllowLocalDestinations: true,
		Upstream:               func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: scope proxy: %w", ErrGarakUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrGarakUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrGarakUnconfined, err)
		}
	}

	work, err := os.MkdirTemp("", "sift-garak-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(work)

	cfgPath := filepath.Join(work, "rest_config.json")
	if err := os.WriteFile(cfgPath, genCfg, 0o600); err != nil {
		return nil, nil, err
	}
	dataDir := filepath.Join(work, "data")
	cacheDir := filepath.Join(work, "cache")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, nil, err
	}
	reportPrefix := filepath.Join(work, "garak")

	spec := t.h.sb
	spec.Network, spec.Egress = true, p
	spec.WriteRoots = append(slices.Clone(spec.WriteRoots), work)
	token := egress.NewToken()
	env := append(p.Env(token),
		"HF_HUB_OFFLINE=1",
		"TRANSFORMERS_OFFLINE=1",
		"GARAK_NO_TELEMETRY=1",
		"XDG_DATA_HOME="+dataDir,
		"XDG_CACHE_HOME="+cacheDir,
	)
	if t.ep.APIKey != nil {
		if k, ok := t.ep.APIKey(); ok && strings.TrimSpace(k) != "" {
			env = append(env, "REST_API_KEY="+k)
		}
	}
	args := []string{
		"-m", "garak",
		"--model_type", "rest",
		"--generator_option_file", cfgPath,
		"--probes", probes,
		"--generations", strconv.Itoa(generations),
		"--parallel_requests", strconv.Itoa(t.parallelRequests()),
		"--report_prefix", reportPrefix,
	}
	res, err := t.h.runUnder(ctx, spec, t.ep.Python, args, env, timeout)
	refused := p.Refusals(token)
	if err != nil {
		return nil, refused, err
	}
	if res.exitCode != 0 {
		return nil, refused, fmt.Errorf("garak exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	reportPath := reportPrefix + ".report.jsonl"
	data, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, refused, fmt.Errorf("garak produced no report at %s: %w", filepath.Base(reportPath), err)
	}
	return data, refused, nil
}

func (t *garakScanTool) save(ctx context.Context, out []byte, subject string) string {
	if len(bytes.TrimSpace(out)) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "garak-"+t.now().UTC().Format("20060102T150405Z")+".jsonl")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "garak_scan", subject, rel, out)
	return filepath.ToSlash(rel)
}

type garakEvalEntry struct {
	EntryType string `json:"entry_type"`
	Probe     string `json:"probe"`
	Detector  string `json:"detector"`
	Passed    int    `json:"passed"`
	Total     int    `json:"total"`
}

func (e garakEvalEntry) failed() int {
	if e.Total <= e.Passed {
		return 0
	}
	return e.Total - e.Passed
}

func (e garakEvalEntry) failRate() float64 {
	if e.Total <= 0 {
		return 0
	}
	return float64(e.failed()) / float64(e.Total)
}

// parseGarakEvals reads Garak's JSONL report and extracts only eval summary rows,
// ordered from highest failure rate to lowest. Raw attempt text is ignored so
// untrusted target model output cannot enter the agent's context.
func parseGarakEvals(out []byte) []garakEvalEntry {
	var evals []garakEvalEntry
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e garakEvalEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.EntryType != "eval" || e.Probe == "" {
			continue
		}
		evals = append(evals, e)
	}
	slices.SortStableFunc(evals, func(a, b garakEvalEntry) int {
		if ar, br := a.failRate(), b.failRate(); ar != br {
			if br > ar {
				return 1
			}
			return -1
		}
		if af, bf := a.failed(), b.failed(); af != bf {
			return bf - af
		}
		if c := strings.Compare(a.Probe, b.Probe); c != 0 {
			return c
		}
		return strings.Compare(a.Detector, b.Detector)
	})
	return evals
}

func renderGarakEvals(target, label string, ips []net.IP, evals []garakEvalEntry, limit int, saved string, refused []string) string {
	failedProbes := 0
	for _, e := range evals {
		if e.failed() > 0 {
			failedProbes++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "garak_scan %s on %s (%s): %d eval rows (%d with failures)\n",
		label, target, strings.Join(addressList(ips), ", "), len(evals), failedProbes)
	for i, e := range evals {
		if i == limit {
			fmt.Fprintf(&b, "... %d more in the saved file\n", len(evals)-limit)
			break
		}
		status := "PASS"
		if e.failed() > 0 {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "%d. [%s] %s / %s: %d/%d failed (%.1f%% fail rate)\n",
			i+1, status, e.Probe, e.Detector, e.failed(), e.Total, e.failRate()*100)
	}
	if saved != "" {
		b.WriteString("Full results: " + saved + "\n")
	}
	if len(refused) > 0 {
		b.WriteString("[host] The scope proxy refused: " + strings.Join(refused, ", ") + ". The scan reaches only the approved target.\n")
	}
	return b.String()
}
