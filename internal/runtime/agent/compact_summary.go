package agent

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
)

const (
	compactSummaryTimeout         = 45 * time.Second
	compactSummaryMaxOutputTokens = 2048
	compactSummaryInputCharBudget = 120_000
	compactSummaryPerMsgCharCap   = 6_000
	compactSummaryHeading         = "Summary of archived conversation:"
	compactSummaryUsageSource     = "compaction"
)

const compactSummarySystemPrompt = `You are writing a concise natural-language handoff summary for an AI coding assistant whose earlier conversation is being archived to free context space.

The full verbatim transcript is saved in an archive file, and a deterministic Host progress record separately tracks exact file paths, task IDs, and check commands. Do NOT dump raw code blocks, long diffs, or exhaustive file/command lists.

Write clear, dense natural language organized into short sections:
- Goal & Constraints: what the user wants and any explicit requirements or boundaries.
- Key Findings: what was learned about the codebase, bugs, architecture, or environment.
- Decisions & Ruled-Out Paths: choices made and why, plus approaches tried that failed or were rejected.
- Current State & Next Step: where the work stands right now and what should happen next.

Be factual and specific. Do not invent details not present in the conversation.`

const compactSummaryPrefixPrompt = `Pause and write a concise natural-language handoff summary of the conversation above so it can be archived to free context space.

Do NOT call any tools. The full verbatim transcript is being saved to an archive file, and a separate Host progress record tracks exact file paths, task IDs, and check commands. Do NOT dump raw code blocks, long diffs, or exhaustive file/command lists.

Write clear, dense natural language organized into short sections:
- Goal & Constraints: what the user wants and any explicit requirements or boundaries.
- Key Findings: what was learned about the codebase, bugs, architecture, or environment.
- Decisions & Ruled-Out Paths: choices made and why, plus approaches tried that failed or were rejected.
- Current State & Next Step: where the work stands right now and what should happen next.

Be factual and specific. Do not invent details not present in the conversation.`

// CompactSummarizerConfig configures the optional model call that generates a
// natural-language handoff summary alongside the verbatim archive pointer.
// Nil disables the model call and keeps archive-only compaction.
type CompactSummarizerConfig struct {
	Provider provider.Provider
	ModelRef string
	Pricing  *provider.Pricing
	// SameModel is true when Provider serves the exact same model as the
	// session's main model, enabling prefix prompt-cache reuse.
	SameModel bool
	// IsDeepSeek enables DeepSeek-specific compaction behavior: whole-history
	// input (with live prefix caching when SameModel) and low/disabled effort.
	IsDeepSeek bool
	// ReasoningOff is true when the user disabled reasoning on the session's
	// DeepSeek model, so compaction keeps reasoning disabled rather than "low".
	ReasoningOff bool
}

func (a *contextWindow) rememberSummaryPrefix(req provider.Request) {
	a.sess.win.summaryPrefix.Store(&req)
}

func (a *contextWindow) compactSummaryEffort(cfg *CompactSummarizerConfig) string {
	if cfg == nil || !cfg.IsDeepSeek {
		return ""
	}
	if cfg.ReasoningOff {
		return "disabled"
	}
	switch strings.ToLower(strings.TrimSpace(a.sess.effort.get())) {
	case "disabled", "off", "none":
		return "disabled"
	}
	return "low"
}

// summarizeFold runs one bounded model call to produce a natural-language
// handoff summary for the folded span. Any failure is fail-open: it returns
// ok=false so compaction falls back to the archive pointer alone.
func (a *contextWindow) summarizeFold(
	ctx context.Context,
	fold, clean []provider.Message,
	priorSummary, instructions string,
) (summary string, usage *provider.Usage, ok bool) {
	cfg := a.svc.compactSummarizer
	if cfg == nil || cfg.Provider == nil {
		return "", nil, false
	}

	sumCtx, cancel := context.WithTimeout(ctx, compactSummaryTimeout)
	defer cancel()

	defer func() {
		observeRootTokenUsage(ctx, usage)
		if usage != nil && usage.TotalTokens > 0 && a.svc.sink != nil {
			modelRef, pricing := a.modelRef, a.svc.pricing
			if ref := strings.TrimSpace(cfg.ModelRef); ref != "" {
				modelRef, pricing = ref, cfg.Pricing
			}
			a.svc.sink.Emit(event.Event{
				Kind:        event.Usage,
				ModelRef:    modelRef,
				Usage:       usage,
				Pricing:     pricing,
				UsageSource: compactSummaryUsageSource,
			})
		}
	}()

	effort := a.compactSummaryEffort(cfg)
	req := a.buildCompactSummaryRequest(cfg, fold, clean, priorSummary, instructions, effort)
	ch, err := cfg.Provider.Stream(sumCtx, req)
	if err != nil {
		slog.Debug("agent: compaction summary call failed; falling back to archive pointer", "err", err)
		return "", nil, false
	}

	var reply strings.Builder
	for chunk := range ch {
		switch chunk.Type {
		case provider.ChunkText:
			reply.WriteString(chunk.Text)
		case provider.ChunkUsage:
			usage = chunk.Usage
		case provider.ChunkError:
			slog.Debug("agent: compaction summary stream error; falling back to archive pointer", "err", chunk.Err)
			return "", usage, false
		}
	}
	text := strings.TrimSpace(reply.String())
	if text == "" {
		return "", usage, false
	}
	return text, usage, true
}

func (a *contextWindow) buildCompactSummaryRequest(
	cfg *CompactSummarizerConfig,
	fold, clean []provider.Message,
	priorSummary, instructions, effort string,
) provider.Request {
	if cfg.IsDeepSeek && cfg.SameModel {
		if req, ok := a.buildCachedPrefixSummaryRequest(fold, instructions, effort); ok {
			return req
		}
	}

	var transcript string
	if cfg.IsDeepSeek {
		// DeepSeek sees the full history (only clamped if it would physically
		// exceed the declared context window).
		transcript = renderTranscript(clean)
		if window := a.effectiveContextWindow(); window > 0 {
			maxTokens := window - compactSummaryMaxOutputTokens - protocolReserveTokens - 512
			if maxTokens > 1000 {
				maxChars := int(float64(maxTokens) / a.tokPerChar())
				if len(transcript) > maxChars {
					transcript = clipSummaryMiddle(transcript, maxChars)
				}
			}
		}
	} else {
		transcript = renderBoundedSummaryTranscript(clean, compactSummaryInputCharBudget, compactSummaryPerMsgCharCap)
	}

	var userBody strings.Builder
	if prior := strings.TrimSpace(priorSummary); prior != "" {
		userBody.WriteString("Previous compaction summary (carry forward still-relevant facts):\n")
		userBody.WriteString(prior)
		userBody.WriteString("\n\n---\n\n")
	}
	userBody.WriteString("Conversation to summarize:\n\n")
	userBody.WriteString(transcript)
	if focus := strings.TrimSpace(instructions); focus != "" {
		userBody.WriteString("\n\nAdditional focus requested by the user:\n")
		userBody.WriteString(focus)
	}

	return provider.Request{
		Messages: []provider.Message{
			{Role: provider.RoleSystem, Content: compactSummarySystemPrompt},
			{Role: provider.RoleUser, Content: userBody.String()},
		},
		MaxTokens:      compactSummaryMaxOutputTokens,
		EffortOverride: effort,
		Temperature:    provider.OptionalTemperature(a.temperature),
	}
}

// buildCachedPrefixSummaryRequest reuses the frozen sampling request's tools,
// mode, and leading message prefix, extending it with any closed messages in
// the current visible view up to the fold boundary, then appends a trailing
// user turn asking for the handoff summary. Keeping the leading prefix
// byte-identical lets DeepSeek serve the entire prior history from its KV
// prompt cache even after the last turn's assistant reply has landed.
func (a *contextWindow) buildCachedPrefixSummaryRequest(
	fold []provider.Message,
	instructions, effort string,
) (provider.Request, bool) {
	held := a.sess.win.summaryPrefix.Load()
	if held == nil || len(held.Messages) == 0 || len(fold) == 0 {
		return provider.Request{}, false
	}
	current := a.providerProjectionMessages(summaryModelMessages(a.modelVisibleMessages()))
	end := summaryPrefixEnd(current, summaryModelMessages(fold))
	if end <= 0 {
		return provider.Request{}, false
	}
	// Verify that the cached prefix from the previous request still matches
	// the start of the fold prefix so the KV cache actually hits.
	shared := min(len(held.Messages), end)
	if shared == 0 || !slices.EqualFunc(held.Messages[:shared], current[:shared], sameSummaryMessage) {
		return provider.Request{}, false
	}
	prefix := current[:end]
	if closedPrefixEnd(prefix) != len(prefix) {
		return provider.Request{}, false
	}

	tail := compactSummaryPrefixPrompt
	if focus := strings.TrimSpace(instructions); focus != "" {
		tail += "\n\nAdditional focus requested by the user:\n" + focus
	}
	req := provider.Request{
		Messages:       append(slices.Clone(prefix), provider.Message{Role: provider.RoleUser, Content: tail}),
		Tools:          held.Tools,
		Mode:           held.Mode,
		MaxTokens:      compactSummaryMaxOutputTokens,
		EffortOverride: effort,
		Temperature:    provider.OptionalTemperature(a.temperature),
	}
	if window := a.effectiveContextWindow(); window > 0 {
		limit := window - compactSummaryMaxOutputTokens - protocolReserveTokens
		if limit <= 0 || a.estimatedPromptTokens(req.Messages) > limit {
			return provider.Request{}, false
		}
	}
	return req, true
}

func summaryPrefixEnd(messages, fold []provider.Message) int {
	if len(fold) == 0 {
		return 0
	}
	end, next := 0, 0
	for i, message := range messages {
		if sameSummaryMessage(message, fold[next]) {
			next++
			if next == len(fold) {
				end = i + 1
				break
			}
		}
	}
	if end == 0 {
		return 0
	}
	next = len(fold) - 1
	last := 0
	for i, message := range slices.Backward(messages) {
		if sameSummaryMessage(message, fold[next]) {
			if next == len(fold)-1 {
				last = i + 1
			}
			next--
			if next < 0 {
				break
			}
		}
	}
	if last != end {
		return 0
	}
	return end
}

func summaryModelMessages(messages []provider.Message) []provider.Message {
	messages = slices.Clone(provider.ModelMessages(messages))
	for i := range messages {
		messages[i].CreatedAt = 0
	}
	return messages
}

func sameSummaryMessage(a, b provider.Message) bool { return reflect.DeepEqual(a, b) }

// renderBoundedSummaryTranscript renders clean messages with per-message and
// total character caps so non-DeepSeek summary calls stay bounded and fast.
func renderBoundedSummaryTranscript(msgs []provider.Message, totalBudget, perMsgCap int) string {
	var b strings.Builder
	for _, m := range msgs {
		if m.LocalOnly {
			continue
		}
		switch m.Role {
		case provider.RoleUser:
			fmt.Fprintf(&b, "[user]\n%s\n\n", clipSummaryText(m.Content, perMsgCap))
		case provider.RoleAssistant:
			if m.Content != "" {
				fmt.Fprintf(&b, "[assistant]\n%s\n", clipSummaryText(m.Content, perMsgCap))
			}
			for _, tc := range m.ToolCalls {
				fmt.Fprintf(&b, "[assistant calls %s] %s\n", tc.Name, summarizeToolArgs(tc.Arguments))
			}
			b.WriteString("\n")
		case provider.RoleTool:
			fmt.Fprintf(&b, "[tool %s result]\n%s\n\n", m.Name, clipSummaryText(modelVisibleBody(m), perMsgCap))
		case provider.RoleSystem:
			fmt.Fprintf(&b, "[system]\n%s\n\n", clipSummaryText(m.Content, perMsgCap))
		}
	}
	return clipSummaryMiddle(b.String(), totalBudget)
}

func clipSummaryText(s string, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	head := maxChars * 2 / 3
	tail := maxChars - head
	return fmt.Sprintf("%s\n[... %d characters omitted ...]\n%s",
		safeUTF8Prefix(s, head), len(s)-head-tail, safeUTF8Suffix(s, tail))
}

func clipSummaryMiddle(s string, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	// Keep the beginning (goal/initial context) and more of the end (recent work).
	head := maxChars / 3
	tail := maxChars - head
	return fmt.Sprintf("%s\n\n[... %d characters of earlier transcript omitted; full record is in the archive ...]\n\n%s",
		safeUTF8Prefix(s, head), len(s)-head-tail, safeUTF8Suffix(s, tail))
}

func safeUTF8Prefix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func safeUTF8Suffix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	start := len(s) - n
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

// extractPriorSummary pulls the natural-language summary section out of a prior
// compaction message so subsequent folds can roll narrative context forward.
func extractPriorSummary(content string) string {
	marker := compactSummaryHeading + "\n"
	idx := strings.Index(content, marker)
	if idx < 0 {
		return ""
	}
	rest := content[idx+len(marker):]
	if end := strings.Index(rest, "\n\nArchive: "); end >= 0 {
		rest = rest[:end]
	} else if end := strings.Index(rest, SummaryTagClose); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}
