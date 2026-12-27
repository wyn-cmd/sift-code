// Package anthropic implements the Anthropic Messages API provider (POST
// /v1/messages, SSE streaming) with a hand-written net/http client — no SDK. It
// self-registers under the "anthropic" kind, so any Claude model is a config
// instance rather than code.
//
// Two notes, both rooted in the transport-agnostic provider.Message abstraction:
//
//   - Extended thinking is opt-in (provider config thinking="adaptive"). Anthropic
//     requires the *signed* thinking block be replayed on the next turn when a tool
//     call followed thinking, so Message carries ReasoningSignature alongside
//     ReasoningContent and this provider replays the signed block on the next
//     request. DeepSeek's Anthropic endpoint instead uses unsigned thinking blocks,
//     thinking.type enabled|disabled, and output_config.effort; requests carrying
//     tools must replay all provider reasoning. Some other compatible gateways such
//     as LongCat use the binary toggle without output_config. (redacted_thinking
//     blocks are not yet captured/replayed.)
//   - Native Anthropic requests omit temperature/top_p. Current Claude models
//     (Opus 4.8/4.7) reject sampling parameters with a 400; Anthropic steers
//     behavior via prompting instead. DeepSeek's compatible endpoint accepts the
//     caller's temperature, so that field is preserved only for DeepSeek.
package anthropic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"reasonix/internal/contract/provider"
	"reasonix/internal/model/openai"
)

// defaultStreamIdleTimeout caps how long a started SSE stream may go silent before
// it's treated as a dropped connection — a half-open TCP connection (proxy switched
// mid-stream) sends no RST, so scanner.Scan() would block forever. Generous on
// purpose; live streams emit far more often. Stored per-client (client.idleTimeout)
// so a test can shorten it without a shared global that races other watchdogs.
const defaultStreamIdleTimeout = provider.StreamIdleTimeout

const (
	// anthropicVersion is the required API version header value.
	anthropicVersion = "2023-06-01"
	// defaultBaseURL is the first-party endpoint; config may override it (e.g. a
	// gateway). Bedrock/Vertex use a different request shape and are out of scope.
	defaultBaseURL = "https://api.anthropic.com"
	// defaultMaxTokens is the mandatory Anthropic fallback when neither config
	// nor request supplies max_tokens. Ordinary turns use 16K; reasoning-capable
	// paths raise via AutoOutputBudget. 128K is never automatic.
	defaultMaxTokens = provider.DefaultOrdinaryOutputTokens
)

func init() {
	provider.Register("anthropic", New)
}

// New builds an Anthropic provider from a resolved config.
func New(cfg provider.Config) (provider.Provider, error) {
	if cfg.Model == "" {
		return nil, fmt.Errorf("anthropic: model is required for provider %q", cfg.Name)
	}
	name := cfg.Name
	if name == "" {
		name = "anthropic"
	}
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	// Anthropic's API surface is at {root}/v1/messages, so c.baseURL stores
	// the *root* -- without any trailing /v1. The setup wizard, however, lets
	// users paste a full OpenAI-compatible URL (e.g.
	// "https://proxy.example.com/v1") because that's what /models probes
	// expect. Stripping the trailing /v1 here makes both forms land on the
	// same endpoint without forcing users to remember Anthropic's quirky
	// root-vs-versioned split. Without this, a user pasting
	// "https://proxy.example.com/v1" would probe /v1/models successfully
	// but get the chat client concatenating onto
	// "https://proxy.example.com/v1/v1/messages" -- a 404.
	root := strings.TrimRight(baseURL, "/")
	root = strings.TrimSuffix(root, "/v1")
	if root == "" {
		root = defaultBaseURL
	}
	requestURL, _ := cfg.Extra["request_url"].(string)
	requestURL = strings.TrimSpace(requestURL)
	if requestURL == "" || provider.EndpointOverrideRepeatsBase(requestURL, root, root+"/v1") {
		requestURL = root + "/v1/messages"
	}
	officialDeepSeek := openai.IsDeepSeek(root)
	keyEnv, _ := cfg.Extra["api_key_env"].(string) // for actionable auth errors
	keySource, _ := cfg.Extra["api_key_source"].(string)
	thinking, effort := resolveReasoning(root, cfg.Extra)
	thinking, effort, err := resolveMiniMaxReasoning(cfg, thinking, effort)
	if err != nil {
		return nil, err
	}
	supportedEfforts, _ := cfg.Extra["supported_efforts"].([]string)
	vision, _ := cfg.Extra["vision"].(bool)
	// DeepSeek's Anthropic-compatible endpoint documents image source blocks, so
	// the constraint is the model's rather than the endpoint's. Defense in depth,
	// independent of config or extension capability metadata.
	vision = vision && (!officialDeepSeek || openai.DeepSeekTakesImages(cfg.Model))
	webSearch, _ := cfg.Extra["web_search"].(bool)
	headers, _ := cfg.Extra["headers"].(map[string]string)
	authHeader, _ := cfg.Extra["auth_header"].(bool)
	maxOutputTokens, _ := cfg.Extra["max_output_tokens"].(int)
	autoMaxTokens := maxOutputTokens <= 0
	if autoMaxTokens {
		// Messages requires max_tokens. 0 = automatic; negative also falls back
		// because the wire field is mandatory.
		reasoningOn := officialDeepSeek &&
			!strings.EqualFold(thinking, "disabled") &&
			!strings.EqualFold(effort, "disabled") &&
			!strings.EqualFold(effort, "off") &&
			!strings.EqualFold(effort, "none")
		if officialDeepSeek {
			maxOutputTokens = provider.AutoOutputBudget(reasoningOn, effort)
		} else {
			// Native Anthropic and unknown gateways: conservative ordinary default.
			maxOutputTokens = defaultMaxTokens
			if thinking == "adaptive" || thinking == "enabled" || effort == "enabled" {
				maxOutputTokens = provider.AutoOutputBudget(true, effort)
			}
		}
	}
	httpClient, err := newHTTPClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("anthropic: network: %w", err)
	}
	return &client{
		name:             name,
		apiKey:           cfg.APIKeyResolver(),
		keyEnv:           keyEnv,
		keySource:        keySource,
		baseURL:          root,
		requestURL:       requestURL,
		model:            cfg.Model,
		nativeAnthropic:  provider.IsNativeAnthropic(root),
		deepseek:         speaksDeepSeekContract(root, cfg.Extra),
		thinking:         thinking,
		effort:           effort,
		perRequest:       requestDepths{efforts: deepSeekRequestEfforts(cfg.Model, supportedEfforts), autoBudget: autoMaxTokens},
		vision:           vision,
		mimo:             provider.IsMiMoEndpoint(root),
		webSearch:        webSearch,
		headers:          requestHeaders{custom: cleanCustomHeaders(headers), openCodeSession: provider.NewOpenCodeSessionID()},
		authHeader:       authHeader,
		defaultMaxTokens: maxOutputTokens,
		http:             httpClient, // no overall timeout; lifecycle is ctx-driven
		idleTimeout:      provider.IdleTimeoutFromExtra(cfg.Extra),
	}, nil
}

type client struct {
	name             string
	apiKey           func() string
	keyEnv           string // api_key_env name, surfaced in auth errors
	keySource        string // source of keyEnv, surfaced in auth errors
	baseURL          string
	requestURL       string
	model            string
	nativeAnthropic  bool   // first-party endpoint: documented default-5m cache-write pricing applies
	deepseek         bool   // official DeepSeek Anthropic endpoint: unsigned reasoning replay + automatic cache
	thinking         string // resolved wire mode: adaptive (Anthropic contract) | enabled | disabled | "" = off
	effort           string // output_config.effort: low|medium|high|xhigh|max; "" = provider default
	perRequest       requestDepths
	vision           bool // model accepts image input, embed attached images as base64 image blocks
	mimo             bool // true for MiMo, upgrades legacy tuple schemas to Draft 2020-12
	webSearch        bool // enable server-side web_search tool (DeepSeek Anthropic API)
	headers          requestHeaders
	authHeader       bool // send Authorization: Bearer instead of Anthropic's x-api-key header
	defaultMaxTokens int
	http             *http.Client
	idleTimeout      time.Duration // SSE stall watchdog window; per-provider idle_timeout_seconds, else defaultStreamIdleTimeout
	authed           atomic.Bool   // a request has succeeded — gate transient-401 retry
}

func (c *client) Name() string { return c.name }

func (c *client) deepSeekThinkingEnabled() bool {
	return c != nil && c.deepseek && c.thinking != "disabled" && c.effort != "disabled"
}

// deepSeekAnthropicUsesProEffortMapping mirrors DeepSeek's model routing for the
// Anthropic endpoint. Opus aliases route to V4 Pro; Sonnet/Haiku aliases and
// unsupported model names route to V4 Flash.
func deepSeekAnthropicUsesProEffortMapping(model string) bool {
	model = strings.ToLower(strings.TrimSpace(model))
	return model == "deepseek-v4-pro" || strings.HasPrefix(model, "claude-opus")
}

func normalizeDeepSeekAnthropicEffort(model, effort string) string {
	switch effort {
	case "low":
		if deepSeekAnthropicUsesProEffortMapping(model) {
			return "high"
		}
		return "low"
	case "medium":
		return "high"
	case "xhigh":
		if deepSeekAnthropicUsesProEffortMapping(model) {
			return "max"
		}
		return "high"
	case "high", "max":
		return effort
	default:
		return ""
	}
}

func (c *client) RequiresToolCallReasoning() bool {
	return c.deepSeekThinkingEnabled()
}

func (c *client) sendOpts() provider.SendOptions {
	return provider.SendOptions{
		Provider:   c.name,
		KeyEnv:     c.keyEnv,
		KeySource:  c.keySource,
		KeyPresent: c.apiKey() != "",
		RetryAuth:  c.authed.Load(), HeaderTimeout: c.idleTimeout,
	}
}

func cleanCustomHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		name = strings.TrimSpace(name)
		if name == "" || reservedCustomHeader(name) {
			continue
		}
		out[name] = strings.TrimSpace(value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func reservedCustomHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "content-type", "accept", "x-api-key", "authorization", "anthropic-version":
		return true
	default:
		return false
	}
}

// requestHeaders is what a client adds to every request beyond auth and
// content negotiation, fixed for the client's lifetime.
type requestHeaders struct {
	custom          map[string]string
	openCodeSession string
}

func (h requestHeaders) apply(req *http.Request) {
	applyCustomHeaders(req.Header, h.custom)
	provider.ApplyOpenCodeGoIdentity(req, h.openCodeSession)
	provider.ApplyClientIdentity(req)
}

func applyCustomHeaders(h http.Header, headers map[string]string) {
	for name, value := range cleanCustomHeaders(headers) {
		h.Set(name, value)
	}
}

// bufPool reuses byte buffers for JSON-marshalled request bodies, reducing GC
// churn from repeated alloc/free of ~10-100KB buffers per turn.
var bufPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

func (c *client) Stream(ctx context.Context, req provider.Request) (<-chan provider.Chunk, error) {
	requestCtx := provider.WithRequestAttemptCounter(ctx)
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	wireReq := c.buildRequest(requestCtx, req)
	if err := json.NewEncoder(buf).Encode(wireReq); err != nil {
		bufPool.Put(buf)
		return nil, fmt.Errorf("%s: marshal request: %w", c.name, err)
	}
	body := make([]byte, buf.Len())
	copy(body, buf.Bytes())
	bufPool.Put(buf)

	newReq := func(ctx context.Context) (*http.Request, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.requestURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "text/event-stream")
		if c.authHeader {
			httpReq.Header.Set("Authorization", "Bearer "+c.apiKey())
		} else {
			httpReq.Header.Set("x-api-key", c.apiKey())
		}
		httpReq.Header.Set("anthropic-version", anthropicVersion)
		c.headers.apply(httpReq)
		return httpReq, nil
	}
	resp, err := provider.SendWithRetry(requestCtx, c.http, c.sendOpts(), newReq)
	if err != nil {
		return nil, provider.AnnotateToolSchemaError(err, req.Tools)
	}
	c.authed.Store(true)

	out := make(chan provider.Chunk)
	go c.readStream(requestCtx, resp, out)
	return out, nil
}

// buildRequest converts the transport-agnostic Request into the Messages API shape:
// RoleSystem messages lift to the top-level `system` field; assistant tool calls
// become `tool_use` blocks; RoleTool results become `tool_result` blocks in a user
// turn. Consecutive same-role messages are coalesced because the API requires
// alternating user/assistant turns (tool results are user turns).
func (c *client) buildRequest(_ context.Context, req provider.Request) anthRequest {
	system, msgs := c.buildMessages(req.Messages)
	tools := c.buildTools(req.Tools)
	if !c.deepseek {
		applyCacheBreakpoints(system, tools, msgs)
	}

	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = c.requestOutputBudget(req)
	}
	r := anthRequest{
		Model:     c.model,
		MaxTokens: maxTokens,
		System:    system,
		Messages:  msgs,
		Tools:     tools,
		Stream:    true,
	}
	c.applyThinkingConfig(&r, req)
	return r
}

func (c *client) buildMessages(messages []provider.Message) ([]textBlock, []anthMessage) {
	var system []textBlock
	var msgs []anthMessage

	// appendBlocks adds blocks under role, merging into the previous message when
	// it shares the role (keeps user/assistant strictly alternating).
	appendBlocks := func(role string, blocks ...contentBlock) {
		if len(blocks) == 0 {
			return
		}
		if n := len(msgs); n > 0 && msgs[n-1].Role == role {
			msgs[n-1].Content = append(msgs[n-1].Content, blocks...)
			return
		}
		msgs = append(msgs, anthMessage{Role: role, Content: blocks})
	}

	for _, m := range provider.SanitizeToolPairing(provider.WithoutVideosAll(messages, provider.VideoNotSentNote)) {
		switch m.Role {
		case provider.RoleSystem:
			if m.Content != "" {
				system = append(system, textBlock{Type: "text", Text: m.Content})
			}
		case provider.RoleUser:
			appendBlocks("user", c.userBlocks(m)...)
		case provider.RoleTool:
			appendBlocks("user", c.toolResultBlock(m))
		case provider.RoleAssistant:
			appendBlocks("assistant", c.assistantBlocks(m)...)
		}
	}
	return system, msgs
}

func (c *client) userBlocks(m provider.Message) []contentBlock {
	var blocks []contentBlock
	if m.Content != "" {
		blocks = append(blocks, contentBlock{Type: "text", Text: m.Content})
	}
	if !c.vision {
		return blocks
	}
	for _, url := range m.Images {
		if mt, data, ok := provider.ParseImageDataURL(url); ok {
			blocks = append(blocks, contentBlock{Type: "image", Source: &imageSource{Type: "base64", MediaType: mt, Data: data}})
		}
	}
	return blocks
}

func (c *client) toolResultBlock(m provider.Message) contentBlock {
	content := m.Content
	if content == "" {
		content = "(no output)" // tool_result content must be non-empty
	}
	block := contentBlock{Type: "tool_result", ToolUseID: m.ToolCallID, Content: content}
	if c.vision {
		if blocks := toolResultBlocks(content, m.Images); blocks != nil {
			block.Content = blocks
		}
	}
	return block
}

func (c *client) assistantBlocks(m provider.Message) []contentBlock {
	var blocks []contentBlock
	if block := c.replayThinking(m); block != nil {
		blocks = append(blocks, *block)
	}
	if m.Content != "" {
		blocks = append(blocks, contentBlock{Type: "text", Text: m.Content})
	}
	for _, tc := range m.ToolCalls {
		input := json.RawMessage(tc.Arguments)
		if len(input) == 0 {
			input = json.RawMessage("{}") // input is required, even when empty
		}
		blocks = append(blocks, contentBlock{Type: "tool_use", ID: tc.ID, Name: tc.Name, Input: input})
	}
	return blocks
}

func (c *client) buildTools(defs []provider.ToolSchema) []anthTool {
	var tools []anthTool
	if c.webSearch {
		tools = append(tools, anthTool{Type: "web_search_20250305", Name: "web_search"})
	}
	for _, t := range defs {
		schema := t.Parameters
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object","properties":{}}`)
		}
		if c.mimo {
			schema = provider.NormalizeLegacyTupleItemsForDraft202012(schema)
		}
		tools = append(tools, anthTool{Name: t.Name, Description: t.Description, InputSchema: schema})
	}
	return tools
}

// Prompt-cache breakpoints (ephemeral, prefix-match). DeepSeek ignores
// cache_control and manages prefix caching automatically, so keep those fields
// off its wire entirely. Render order for native Anthropic is
// tools -> system -> messages, so a marker on the last system block caches
// tools+system together; with no system, mark the last tool. A marker on the
// last block of the last message caches the conversation prefix.
func applyCacheBreakpoints(system []textBlock, tools []anthTool, msgs []anthMessage) {
	if n := len(system); n > 0 {
		system[n-1].CacheControl = ephemeral()
	} else if n := len(tools); n > 0 {
		tools[n-1].CacheControl = ephemeral()
	}
	if n := len(msgs); n > 0 {
		if k := len(msgs[n-1].Content); k > 0 {
			msgs[n-1].Content[k-1].CacheControl = ephemeral()
		}
	}
}

// Extended thinking is provider-specific. DeepSeek defaults to enabled and
// accepts output_config.effort alongside its binary toggle. Adaptive reaches
// here only for endpoints under Anthropic's contract (resolveReasoning);
// LongCat-style gateways take enabled|disabled and reject output_config.
func (c *client) applyThinkingConfig(r *anthRequest, req provider.Request) {
	if c.deepseek {
		r.Temperature = req.Temperature
		t := c.thinking
		if t != "disabled" {
			t = "enabled"
		}
		if c.effort == "disabled" {
			t = "disabled"
		}
		effort := c.effort
		if ov := strings.ToLower(strings.TrimSpace(req.EffortOverride)); ov != "" {
			if ov == "disabled" || ov == "off" || ov == "none" {
				t = "disabled"
			} else if t != "disabled" {
				effort = ov
			}
		}
		r.Thinking = &thinkingConfig{Type: t}
		if t != "disabled" {
			effort = normalizeDeepSeekAnthropicEffort(c.model, effort)
			switch effort {
			case "low", "high", "max":
				r.OutputConfig = &outputConfig{Effort: effort}
			}
		}
		return
	}
	t := c.thinking
	if c.effort == "enabled" || c.effort == "disabled" {
		t = c.effort // on a binary endpoint /effort is the toggle itself
	}
	switch t {
	case "adaptive":
		r.Thinking = c.adaptiveThinkingConfig()
		if c.effort != "" {
			r.OutputConfig = &outputConfig{Effort: c.effort}
		}
	case "enabled", "disabled":
		r.Thinking = &thinkingConfig{Type: t}
	}
}

// readStream parses the Messages API SSE stream into Chunks. Text deltas emit live;
// each tool_use content block emits a ChunkToolCallStart when its id+name are known
// and a complete ChunkToolCall when the block closes; usage is assembled from
// message_start/message_delta usage (compatible gateways may put every counter
// in the final delta) and emitted once before ChunkDone.
func (c *client) readStream(ctx context.Context, resp *http.Response, out chan<- provider.Chunk) {
	defer resp.Body.Close()
	defer close(out)

	idleTimeout := c.idleTimeout
	if idleTimeout <= 0 { // zero-value client (constructed without New)
		idleTimeout = defaultStreamIdleTimeout
	}
	activity, stalled, stopWatchdog := startIdleWatchdog(ctx, resp.Body, idleTimeout)
	defer stopWatchdog()

	sp := &streamParser{
		ctx:             ctx,
		name:            c.name,
		nativeAnthropic: c.nativeAnthropic,
		sink:            &chunkSink{ctx: ctx, out: out},
		tools:           map[int]*provider.ToolCall{},
		argBuckets:      map[int]int{},
		server:          serverBlock{index: -1},
	}
	defer func() { sp.finishUsage(true) }()

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		select {
		case activity <- struct{}{}:
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		var ev streamEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			sp.fail(provider.StreamDecodeError(c.name, data, err))
			return
		}
		done, ok := sp.handleEvent(ev)
		if !ok {
			return
		}
		if done {
			if sp.finishUsage(false) {
				sp.sink.send(provider.Chunk{Type: provider.ChunkDone})
			}
			return
		}
	}

	if ctx.Err() != nil {
		return
	}
	if stalled.Load() {
		err := fmt.Errorf("%s: stream stalled — no data for %s, connection likely dropped; raise idle_timeout_seconds to allow a longer silence", c.name, idleTimeout)
		sp.fail(provider.StreamInterrupt(err, provider.StreamInterruptIdleTimeout))
		return
	}
	if err := scanner.Err(); err != nil {
		sp.fail(provider.ReadCut(c.name, err))
		return
	}
	sp.fail(provider.StreamInterrupt(
		fmt.Errorf("%s: stream ended before message_stop: %w", c.name, io.ErrUnexpectedEOF),
		provider.StreamInterruptPrematureEOF,
	))
}

func startIdleWatchdog(ctx context.Context, body io.Closer, idleTimeout time.Duration) (chan<- struct{}, *atomic.Bool, func()) {
	done := make(chan struct{})
	activity := make(chan struct{}, 1)
	var stalled atomic.Bool
	go func() {
		idle := time.NewTimer(idleTimeout)
		defer idle.Stop()
		for {
			select {
			case <-ctx.Done():
				body.Close()
				return
			case <-idle.C:
				stalled.Store(true)
				body.Close()
				return
			case <-activity:
				if !idle.Stop() {
					select {
					case <-idle.C:
					default:
					}
				}
				idle.Reset(idleTimeout)
			case <-done:
				return
			}
		}
	}()
	return activity, &stalled, func() { close(done) }
}

type streamParser struct {
	ctx             context.Context
	name            string
	nativeAnthropic bool
	sink            *chunkSink
	tools           map[int]*provider.ToolCall
	argBuckets      map[int]int
	server          serverBlock
	usage           streamUsage
	stopReason      string
}

func (sp *streamParser) finishUsage(partial bool) bool {
	return sp.usage.finish(sp.ctx, sp.nativeAnthropic, sp.stopReason, partial, sp.sink.send)
}

func (sp *streamParser) fail(err error) {
	if sp.finishUsage(true) {
		sp.sink.send(provider.Chunk{Type: provider.ChunkError, Err: err})
	}
}

func (sp *streamParser) handleEvent(ev streamEvent) (done, ok bool) {
	switch ev.Type {
	case "message_start":
		if ev.Message != nil && ev.Message.Usage != nil {
			sp.usage.merge(ev.Message.Usage)
		}
	case "content_block_start":
		return false, sp.handleBlockStart(ev)
	case "content_block_delta":
		return false, sp.handleDelta(ev)
	case "content_block_stop":
		if tc := sp.tools[ev.Index]; tc != nil {
			if !sp.sink.send(provider.Chunk{Type: provider.ChunkToolCall, ToolCall: tc}) {
				return false, false
			}
			delete(sp.tools, ev.Index)
		}
	case "message_delta":
		if ev.Delta != nil && ev.Delta.StopReason != "" {
			sp.stopReason = ev.Delta.StopReason
		}
		sp.usage.merge(ev.Usage)
	case "message_stop":
		return true, true
	case "error":
		sp.fail(anthropicStreamError(sp.name, ev.Error, sp.sink.emitted))
		return false, false
	}
	return false, true
}

func (sp *streamParser) handleBlockStart(ev streamEvent) bool {
	if ev.ContentBlock == nil {
		return true
	}
	if ev.ContentBlock.Type == "tool_use" {
		tc := &provider.ToolCall{ID: ev.ContentBlock.ID, Name: ev.ContentBlock.Name}
		sp.tools[ev.Index] = tc
		return sp.sink.send(provider.Chunk{Type: provider.ChunkToolCallStart, ToolCall: &provider.ToolCall{ID: tc.ID, Name: tc.Name}})
	}
	return sp.server.begin(ev.Index, ev.ContentBlock, sp.sink.send)
}

func (sp *streamParser) handleDelta(ev streamEvent) bool {
	if ev.Delta == nil {
		return true
	}
	switch ev.Delta.Type {
	case "text_delta":
		if ev.Delta.Text != "" {
			return sp.sink.send(provider.Chunk{Type: provider.ChunkText, Text: ev.Delta.Text})
		}
	case "thinking_delta":
		if ev.Delta.Thinking != "" {
			return sp.sink.send(provider.Chunk{Type: provider.ChunkReasoning, Text: ev.Delta.Thinking})
		}
	case "signature_delta":
		if ev.Delta.Signature != "" {
			return sp.sink.send(provider.Chunk{Type: provider.ChunkReasoning, Signature: ev.Delta.Signature})
		}
	case "web_search_tool_result_delta":
		return sp.server.resultDelta(ev.Index, ev.Delta.WebSearchResults, sp.sink.send)
	case "input_json_delta":
		return sp.handleArgsDelta(ev)
	}
	return true
}

func (sp *streamParser) handleArgsDelta(ev streamEvent) bool {
	if sp.server.args(ev.Index, ev.Delta.PartialJSON) {
		return true
	}
	tc := sp.tools[ev.Index]
	if tc == nil {
		return true
	}
	tc.Arguments += ev.Delta.PartialJSON
	if bucket := len(tc.Arguments) / 2048; bucket > sp.argBuckets[ev.Index] {
		sp.argBuckets[ev.Index] = bucket
		return sp.sink.send(provider.Chunk{Type: provider.ChunkToolCallArgsDelta, ToolCall: &provider.ToolCall{ID: tc.ID, Name: tc.Name}, ArgChars: len(tc.Arguments)})
	}
	return true
}
