package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/contract/tool"
	"reasonix/internal/state/sessionstore"
)

type captureSummaryProvider struct {
	reqs  []provider.Request
	reply string
	usage *provider.Usage
	err   error
}

func (p *captureSummaryProvider) Name() string { return "capture-summary" }
func (p *captureSummaryProvider) Stream(_ context.Context, req provider.Request) (<-chan provider.Chunk, error) {
	p.reqs = append(p.reqs, req)
	if p.err != nil {
		return nil, p.err
	}
	ch := make(chan provider.Chunk, 2)
	if p.reply != "" {
		ch <- provider.Chunk{Type: provider.ChunkText, Text: p.reply}
	}
	if p.usage != nil {
		ch <- provider.Chunk{Type: provider.ChunkUsage, Usage: p.usage}
	}
	close(ch)
	return ch, nil
}

func TestFoldArchiveWithSummary_EmbedsSummaryAndEmitsUsage(t *testing.T) {
	sumProv := &captureSummaryProvider{
		reply: "- Goal: fix auth bug\n- Decisions: switch to JWT verification\n- Next Step: run unit tests",
		usage: &provider.Usage{PromptTokens: 400, CompletionTokens: 60, TotalTokens: 460},
	}
	var usageEvents []event.Event
	sink := event.FuncSink(func(e event.Event) {
		if e.Kind == event.Usage {
			usageEvents = append(usageEvents, e)
		}
	})
	a := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir: testenv.TempDir(t),
		CompactSummarizer: &CompactSummarizerConfig{
			Provider: sumProv,
			ModelRef: "anthropic/claude-haiku-5-5",
		},
	}, sink)

	fold := []provider.Message{
		{Role: provider.RoleUser, Content: "Please investigate the auth bug"},
		{Role: provider.RoleAssistant, Content: "Found the root cause in middleware."},
	}
	res, err := a.window().foldArchiveWithSummary(context.Background(), fold, "keep auth decisions")
	if err != nil {
		t.Fatalf("foldArchiveWithSummary: %v", err)
	}
	if res.Mode != CompactionModeSummarized {
		t.Fatalf("Mode = %q, want %q", res.Mode, CompactionModeSummarized)
	}
	if !strings.Contains(res.Text, compactSummaryHeading) || !strings.Contains(res.Text, "switch to JWT verification") {
		t.Fatalf("expected NL summary in pointer text, got:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "Archive: ") {
		t.Fatalf("expected Archive pointer alongside summary, got:\n%s", res.Text)
	}
	if res.RequestCount != 1 || res.Usage == nil || res.Usage.TotalTokens != 460 {
		t.Fatalf("unexpected usage/request count: count=%d usage=%+v", res.RequestCount, res.Usage)
	}
	if len(usageEvents) != 1 || usageEvents[0].UsageSource != compactSummaryUsageSource || usageEvents[0].ModelRef != "anthropic/claude-haiku-5-5" {
		t.Fatalf("unexpected usage events: %+v", usageEvents)
	}
	if len(sumProv.reqs) != 1 || sumProv.reqs[0].EffortOverride != "" {
		t.Fatalf("expected 1 request with empty effort override for non-DeepSeek, got %+v", sumProv.reqs)
	}
}

func TestFoldArchiveWithSummary_FailOpenFallsBackToArchiveOnly(t *testing.T) {
	sumProv := &captureSummaryProvider{err: errors.New("upstream 503")}
	a := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir: testenv.TempDir(t),
		CompactSummarizer: &CompactSummarizerConfig{
			Provider: sumProv,
			ModelRef: "openai/gpt-5.6",
		},
	}, event.Discard)

	fold := []provider.Message{
		{Role: provider.RoleUser, Content: "First task"},
		{Role: provider.RoleAssistant, Content: "Completed first task."},
	}
	res, err := a.window().foldArchiveWithSummary(context.Background(), fold, "")
	if err != nil {
		t.Fatalf("expected fail-open archive success, got err: %v", err)
	}
	if res.Mode != CompactionModeArchived {
		t.Fatalf("Mode = %q, want %q on fallback", res.Mode, CompactionModeArchived)
	}
	if strings.Contains(res.Text, compactSummaryHeading) {
		t.Fatalf("did not expect summary heading on fallback:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "Archive: ") {
		t.Fatalf("expected archive pointer on fallback:\n%s", res.Text)
	}
}

func TestFoldArchiveWithSummary_DeepSeekReusesCachedPrefixAndLowEffort(t *testing.T) {
	sumProv := &captureSummaryProvider{reply: "DeepSeek cached summary"}
	sess := sessionstore.NewSession("system prompt")
	sess.Add(provider.Message{Role: provider.RoleUser, Content: "Check server logs"})
	sess.Add(provider.Message{Role: provider.RoleAssistant, Content: "Checked logs, found timeout."})

	a := New(&mockProvider{}, tool.NewRegistry(), sess, Options{
		ArchiveDir:    testenv.TempDir(t),
		ContextWindow: 200_000,
		CompactSummarizer: &CompactSummarizerConfig{
			Provider:   sumProv,
			ModelRef:   "deepseek/deepseek-flash",
			SameModel:  true,
			IsDeepSeek: true,
		},
	}, event.Discard)

	// Simulate the frozen sampling request captured during the live turn.
	visible := summaryModelMessages(a.window().modelVisibleMessages())
	sampleTools := []provider.ToolSchema{{Name: "read_file", Description: "read a file"}}
	a.window().rememberSummaryPrefix(provider.Request{
		Messages: visible,
		Tools:    sampleTools,
		Mode:     "fast",
	})

	fold := visible[1:] // everything after system prompt
	res, err := a.window().foldArchiveWithSummary(context.Background(), fold, "")
	if err != nil {
		t.Fatalf("foldArchiveWithSummary: %v", err)
	}
	if res.Mode != CompactionModeSummarized {
		t.Fatalf("Mode = %q, want %q", res.Mode, CompactionModeSummarized)
	}
	if len(sumProv.reqs) != 1 {
		t.Fatalf("expected 1 summary request, got %d", len(sumProv.reqs))
	}
	req := sumProv.reqs[0]
	if req.EffortOverride != "low" {
		t.Fatalf("EffortOverride = %q, want low", req.EffortOverride)
	}
	// Cached prefix must preserve system + conversation messages + tools + mode verbatim.
	if len(req.Messages) != len(visible)+1 {
		t.Fatalf("expected %d messages (prefix + summary tail), got %d", len(visible)+1, len(req.Messages))
	}
	if len(req.Tools) != 1 || req.Tools[0].Name != "read_file" {
		t.Fatalf("expected cached Tools preserved, got %+v", req.Tools)
	}
	if req.Mode != "fast" {
		t.Fatalf("expected cached Mode preserved, got %q", req.Mode)
	}
}

func TestFoldArchiveWithSummary_DeepSeekReasoningOffUsesDisabledEffort(t *testing.T) {
	sumProv := &captureSummaryProvider{reply: "No-thinking summary"}
	a := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir: testenv.TempDir(t),
		CompactSummarizer: &CompactSummarizerConfig{
			Provider:     sumProv,
			ModelRef:     "deepseek/deepseek-flash",
			IsDeepSeek:   true,
			ReasoningOff: true,
		},
	}, event.Discard)

	fold := []provider.Message{
		{Role: provider.RoleUser, Content: "Do X"},
		{Role: provider.RoleAssistant, Content: "Did X"},
	}
	if _, err := a.window().foldArchiveWithSummary(context.Background(), fold, ""); err != nil {
		t.Fatalf("foldArchiveWithSummary: %v", err)
	}
	if len(sumProv.reqs) != 1 || sumProv.reqs[0].EffortOverride != "disabled" {
		t.Fatalf("EffortOverride = %q, want disabled", sumProv.reqs[0].EffortOverride)
	}
}

func TestFoldArchiveWithSummary_DeepSeekSeesWholeHistoryWhileNonDeepSeekTruncates(t *testing.T) {
	largeBody := strings.Repeat("abcdefghij", 1000) // 10,000 chars > compactSummaryPerMsgCharCap (6,000)
	fold := []provider.Message{
		{Role: provider.RoleUser, Content: largeBody},
		{Role: provider.RoleAssistant, Content: "Understood."},
	}

	dsProv := &captureSummaryProvider{reply: "DeepSeek full summary"}
	dsAgent := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir:    testenv.TempDir(t),
		ContextWindow: 1_000_000,
		CompactSummarizer: &CompactSummarizerConfig{
			Provider:   dsProv,
			ModelRef:   "deepseek/deepseek-flash",
			IsDeepSeek: true,
		},
	}, event.Discard)
	if _, err := dsAgent.window().foldArchiveWithSummary(context.Background(), fold, ""); err != nil {
		t.Fatalf("DeepSeek foldArchiveWithSummary: %v", err)
	}
	if !strings.Contains(dsProv.reqs[0].Messages[1].Content, largeBody) {
		t.Fatalf("expected DeepSeek to receive full untruncated history")
	}

	otherProv := &captureSummaryProvider{reply: "Claude bounded summary"}
	otherAgent := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir:    testenv.TempDir(t),
		ContextWindow: 200_000,
		CompactSummarizer: &CompactSummarizerConfig{
			Provider: otherProv,
			ModelRef: "anthropic/claude-haiku-5-5",
		},
	}, event.Discard)
	if _, err := otherAgent.window().foldArchiveWithSummary(context.Background(), fold, ""); err != nil {
		t.Fatalf("Claude foldArchiveWithSummary: %v", err)
	}
	if strings.Contains(otherProv.reqs[0].Messages[1].Content, largeBody) {
		t.Fatalf("expected non-DeepSeek to clip oversized messages")
	}
	if !strings.Contains(otherProv.reqs[0].Messages[1].Content, "characters omitted") {
		t.Fatalf("expected omission marker in non-DeepSeek bounded transcript")
	}
}

func TestFoldArchiveWithSummary_RefoldCarriesPriorSummary(t *testing.T) {
	sumProv := &captureSummaryProvider{reply: "First handoff summary"}
	a := New(&mockProvider{}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{
		ArchiveDir: testenv.TempDir(t),
		CompactSummarizer: &CompactSummarizerConfig{
			Provider: sumProv,
			ModelRef: "anthropic/claude-haiku-5-5",
		},
	}, event.Discard)

	first, err := a.window().foldArchiveWithSummary(context.Background(), []provider.Message{
		{Role: provider.RoleUser, Content: "step 1"},
		{Role: provider.RoleAssistant, Content: "done 1"},
	}, "")
	if err != nil {
		t.Fatalf("first fold: %v", err)
	}

	sumProv.reply = "Second rolled-up summary"
	_, err = a.window().foldArchiveWithSummary(context.Background(), []provider.Message{
		formatSummaryMessage(first.Text),
		{Role: provider.RoleUser, Content: "step 2"},
		{Role: provider.RoleAssistant, Content: "done 2"},
	}, "")
	if err != nil {
		t.Fatalf("second fold: %v", err)
	}
	if len(sumProv.reqs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(sumProv.reqs))
	}
	if !strings.Contains(sumProv.reqs[1].Messages[1].Content, "First handoff summary") {
		t.Fatalf("expected second summary prompt to carry forward prior summary, got:\n%s", sumProv.reqs[1].Messages[1].Content)
	}
}

type recordingLoopProvider struct {
	reqs         []provider.Request
	summaryReply string
}

func (p *recordingLoopProvider) Name() string { return "deepseek-flash" }

func (p *recordingLoopProvider) Stream(_ context.Context, req provider.Request) (<-chan provider.Chunk, error) {
	p.reqs = append(p.reqs, req)
	text := "Completed step and verified behavior."
	if len(req.Messages) > 0 && strings.Contains(req.Messages[len(req.Messages)-1].Content, "natural-language handoff summary") {
		text = p.summaryReply
	}
	ch := make(chan provider.Chunk, 2)
	ch <- provider.Chunk{Type: provider.ChunkText, Text: text}
	ch <- provider.Chunk{Type: provider.ChunkUsage, Usage: &provider.Usage{PromptTokens: 500, CompletionTokens: 80, TotalTokens: 580}}
	close(ch)
	return ch, nil
}

// TestCompactSummaryCacheMissMeasurement runs a multi-turn session through
// compaction and measures the exact prefix cache hit vs cache miss on:
//  1. the DeepSeek compaction summary call itself, and
//  2. the first normal request immediately after compaction (compared against
//     archive-only compaction).
func TestCompactSummaryCacheMissMeasurement(t *testing.T) {
	realisticSummary := strings.Join([]string{
		"- Goal & Constraints: Refactor the authentication middleware to validate JWTs and preserve backward compatibility with API keys.",
		"- Key Findings: Existing token parser in internal/auth/middleware.go strips bearer prefixes inconsistently; rate limiter runs before auth.",
		"- Decisions & Ruled-Out Paths: Chose standard RS256 verification with cached JWKS; ruled out opaque session lookup due to p99 latency.",
		"- Current State & Next Step: Middleware and unit tests updated; next step is running integration tests and checking error codes.",
	}, "\n")

	runScenario := func(withSummary bool) (preReq, sumReq, postReq provider.Request, hasSum bool) {
		prov := &recordingLoopProvider{summaryReply: realisticSummary}
		reg := tool.NewRegistry()
		reg.Add(echoTool{})

		sysPrompt := "BASE SYSTEM PROMPT " + strings.Repeat("policy and tool guidance text. ", 150) // ~4.7K chars (~1.2K tokens)
		sess := sessionstore.NewSession(sysPrompt)
		for i := range 8 {
			sess.Add(provider.Message{
				Role:    provider.RoleUser,
				Content: "Turn " + string(rune('A'+i)) + ": inspect auth flow " + strings.Repeat("context detail ", 40),
			})
			sess.Add(provider.Message{
				Role:    provider.RoleAssistant,
				Content: "Analysis " + string(rune('A'+i)) + ": " + strings.Repeat("codebase findings and reasoning ", 120),
			})
		}

		opts := Options{
			ArchiveDir:    testenv.TempDir(t),
			ContextWindow: 200_000,
		}
		if withSummary {
			opts.CompactSummarizer = &CompactSummarizerConfig{
				Provider:   prov,
				ModelRef:   "deepseek/deepseek-flash",
				SameModel:  true,
				IsDeepSeek: true,
			}
		}
		a := New(prov, reg, sess, opts, event.Discard)

		// 1. Live turn before compaction (warms the prefix cache and stores summaryPrefix).
		if err := a.Run(context.Background(), "Ready for the next step?"); err != nil {
			t.Fatalf("pre-compact Run: %v", err)
		}
		preIdx := len(prov.reqs) - 1
		preReq = prov.reqs[preIdx]

		// 2. Manual compaction.
		verdict, err := a.CompactNow(context.Background(), CompactRequest{})
		if err != nil {
			t.Fatalf("Compact: %v", err)
		}
		if !verdict.Compacted() {
			t.Fatalf("expected compaction to install, got %+v", verdict)
		}
		if withSummary {
			if len(prov.reqs) != preIdx+2 {
				t.Fatalf("expected 1 summary request during Compact, got %d", len(prov.reqs)-1-preIdx)
			}
			sumReq = prov.reqs[preIdx+1]
			hasSum = true
		}

		// 3. First live turn immediately after compaction.
		if err := a.Run(context.Background(), "Now run the integration tests."); err != nil {
			t.Fatalf("post-compact Run: %v", err)
		}
		postReq = prov.reqs[len(prov.reqs)-1]
		return preReq, sumReq, postReq, hasSum
	}

	measure := func(prev, cur provider.Request) (hitTok, missTok, totalTok int) {
		toolsMatch := string(NormalizedToolSchemas(prev.Tools)) == string(NormalizedToolSchemas(cur.Tools))
		toolsTok := len(NormalizedToolSchemas(cur.Tools)) / 4
		if toolsMatch {
			hitTok += toolsTok
		} else {
			missTok += toolsTok
		}
		common := 0
		if toolsMatch {
			for common < len(prev.Messages) && common < len(cur.Messages) && sameSummaryMessage(prev.Messages[common], cur.Messages[common]) {
				common++
			}
		}
		for i, m := range cur.Messages {
			tok := msgChars(m) / 4
			if i < common {
				hitTok += tok
			} else {
				missTok += tok
			}
		}
		return hitTok, missTok, hitTok + missTok
	}

	preHybrid, sumHybrid, postHybrid, hasSum := runScenario(true)
	if !hasSum {
		t.Fatal("expected summary call in hybrid scenario")
	}
	if sumHybrid.EffortOverride != "low" {
		t.Fatalf("DeepSeek summary EffortOverride = %q, want low", sumHybrid.EffortOverride)
	}

	sumHit, sumMiss, sumTotal := measure(preHybrid, sumHybrid)
	postHit, postMiss, postTotal := measure(preHybrid, postHybrid)

	preArch, _, postArch, _ := runScenario(false)
	archHit, archMiss, archTotal := measure(preArch, postArch)

	t.Logf("DeepSeek summary call:     hit=%d tok (%.1f%%)  miss=%d tok  total=%d tok",
		sumHit, 100*float64(sumHit)/float64(max(1, sumTotal)), sumMiss, sumTotal)
	t.Logf("First turn AFTER hybrid:   hit=%d tok (%.1f%%)  miss=%d tok  total=%d tok",
		postHit, 100*float64(postHit)/float64(max(1, postTotal)), postMiss, postTotal)
	t.Logf("First turn AFTER archive:  hit=%d tok (%.1f%%)  miss=%d tok  total=%d tok",
		archHit, 100*float64(archHit)/float64(max(1, archTotal)), archMiss, archTotal)
	t.Logf("Extra cache miss from NL summary: +%d tok", postMiss-archMiss)

	// Verify DeepSeek summary call actually hit the prefix cache (>90% of pre-compact history).
	if sumHit < sumTotal*9/10 {
		t.Fatalf("expected DeepSeek summary call to hit >90%% prefix cache, got hit=%d total=%d", sumHit, sumTotal)
	}
	// Verify post-compact request still hits the system+tools prefix cache.
	if postHit == 0 {
		t.Fatalf("expected system+tools prefix to stay cached after compaction")
	}
	// Verify the extra cache miss added by the NL summary is small (<1K tokens).
	if extra := postMiss - archMiss; extra <= 0 || extra > 1000 {
		t.Fatalf("unexpected extra cache miss from NL summary: %d tok", extra)
	}
}
