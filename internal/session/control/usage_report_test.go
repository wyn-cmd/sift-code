package control

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/pricing"
	"reasonix/internal/contract/provider"
	"reasonix/internal/model/billing"
)

func pricedUsageEvent(source string, prompt, completion int, amount string) event.Event {
	q := pricing.CostQuote{
		Original:     pricing.Money{Amount: amount, Currency: "CNY"},
		Selected:     &pricing.Money{Amount: amount, Currency: "CNY"},
		CostComplete: true, Complete: true, DisplayComplete: true,
		Coverage: pricing.CoverageComplete, ModelRef: "deepseek-flash", BillingMode: pricing.BillingModePAYG,
	}
	return event.Event{
		Kind: event.Usage, UsageSource: source, CostQuote: &q,
		Usage: &provider.Usage{PromptTokens: prompt, CompletionTokens: completion, CacheHitTokens: prompt / 2, CacheMissTokens: prompt / 2, RequestCount: 1},
	}
}

func TestUsageSummaryBreaksDownTokensAndCostBySource(t *testing.T) {
	tally := newUsageTally()
	tally.observe(pricedUsageEvent(event.UsageSourceExecutor, 1000, 100, "0.0100"))
	tally.observe(pricedUsageEvent(event.UsageSourcePlanner, 400, 50, "0.0040"))
	tally.observe(pricedUsageEvent("", 600, 60, "0.0060"))
	sum := tally.summary("CNY")
	if sum.Requests != 3 || sum.PromptTokens != 2000 || sum.CompletionTokens != 210 {
		t.Fatalf("summary totals = %+v", sum)
	}
	if !sum.Cost.CostComplete || sum.Cost.Original.Amount != "0.02" {
		t.Fatalf("summary cost = %+v, want 0.020 CNY", sum.Cost)
	}
	if len(sum.Sources) != 2 {
		t.Fatalf("sources = %+v, want executor + planner", sum.Sources)
	}
	if sum.Sources[0].Source != "executor" || sum.Sources[0].Requests != 2 || sum.Sources[0].PromptTokens != 1600 {
		t.Fatalf("top source = %+v", sum.Sources[0])
	}
	if sum.Sources[0].Cost.Original.Amount != "0.016" || sum.Sources[1].PromptTokens != 400 {
		t.Fatalf("source rows = %+v", sum.Sources)
	}
}

func TestControllerUsageReportIncludesWalletBalance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"is_available":true,"balance_infos":[{"currency":"CNY","total_balance":"42.50","granted_balance":"0","topped_up_balance":"42.50"}]}`)
	}))
	defer srv.Close()
	c := New(Options{
		Sink:    event.Discard,
		Balance: billing.NewCache(http.DefaultClient, srv.URL, billing.FormatDeepSeek, "k"),
	})
	c.goalUsageTee.Emit(pricedUsageEvent(event.UsageSourceExecutor, 1200, 80, "0.0123"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rep := c.UsageReport(ctx)
	if rep.Usage.Requests != 1 || rep.Usage.Cost.Original.Amount != "0.0123" {
		t.Fatalf("usage = %+v", rep.Usage)
	}
	if rep.Balance == nil || rep.Balance.Display != "¥42.50" || !rep.Balance.Available {
		t.Fatalf("balance = %+v status=%q", rep.Balance, rep.BalanceStatus)
	}
	text := c.UsageNoticeText(ctx)
	for _, want := range []string{"Session usage (so far)", "requests", "executor", "≈¥0.0123", "¥42.50"} {
		if !strings.Contains(text, want) {
			t.Errorf("notice missing %q:\n%s", want, text)
		}
	}
}

func TestControllerUsageReportExplainsUnconfiguredWallet(t *testing.T) {
	c := New(Options{Sink: event.Discard})
	rep := c.UsageReport(context.Background())
	if rep.Balance != nil || !strings.Contains(rep.BalanceStatus, "not configured") {
		t.Fatalf("report = %+v", rep)
	}
	text := c.UsageNoticeText(context.Background())
	if !strings.Contains(text, "no model requests billed yet") || !strings.Contains(text, "not configured") {
		t.Fatalf("empty notice = %q", text)
	}
}
