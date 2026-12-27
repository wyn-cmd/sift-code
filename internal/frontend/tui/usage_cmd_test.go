package tui

import (
	"strings"
	"testing"
)

func TestFormatUsageReportShowsBreakdownAndBalance(t *testing.T) {
	r := UsageReport{
		Usage: UsageSummary{
			Requests: 3, PromptTokens: 5000, CompletionTokens: 400, ReasoningTokens: 120,
			CacheHitTokens: 3000, CacheMissTokens: 2000,
			Cost: CostQuote{Original: Money{Amount: "0.0310", Currency: "CNY"}, Selected: &Money{Amount: "0.0310", Currency: "CNY"}, CostComplete: true},
			Sources: []UsageSourceSummary{
				{Source: "executor", Requests: 2, PromptTokens: 4000, CompletionTokens: 300, CacheHitTokens: 2400, CacheMissTokens: 1600,
					Cost: CostQuote{Original: Money{Amount: "0.0260", Currency: "CNY"}, CostComplete: true}},
				{Source: "planner", Requests: 1, PromptTokens: 1000, CompletionTokens: 100, CacheHitTokens: 600, CacheMissTokens: 400,
					Cost: CostQuote{Original: Money{Amount: "0.0050", Currency: "CNY"}, CostComplete: true}},
			},
		},
		Balance: &UsageBalance{Display: "¥42.50", Available: true, FetchedAt: "2026-12-27T12:00:00Z"},
	}
	out := formatUsageReport(r)
	for _, want := range []string{"Session usage (so far)", "requests     3", "input        5000 tokens", "output       400 tokens", "≈¥0.031", "executor", "planner", "balance      ¥42.50"} {
		if !strings.Contains(out, want) {
			t.Errorf("usage output missing %q:\n%s", want, out)
		}
	}
	empty := formatUsageReport(UsageReport{})
	if !strings.Contains(empty, "no model requests billed yet") || !strings.Contains(empty, "not configured") {
		t.Fatalf("empty report = %q", empty)
	}
}

func TestUsageIsOfferedInTheLocalCommandMenu(t *testing.T) {
	m, _ := queueModel(t, nil)
	var labels []string
	for _, c := range m.localCommands("/") {
		labels = append(labels, c.Label)
	}
	if !strings.Contains(strings.Join(labels, " "), "/usage") {
		t.Fatalf("menu lacks /usage: %v", labels)
	}
}
