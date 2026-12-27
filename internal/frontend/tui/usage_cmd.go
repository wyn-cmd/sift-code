package tui

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"reasonix/internal/contract/pricing"
)

// UsageReport mirrors the kernel's /usage payload.
type UsageReport struct {
	Usage         UsageSummary  `json:"usage"`
	Balance       *UsageBalance `json:"balance,omitempty"`
	BalanceStatus string        `json:"balanceStatus,omitempty"`
}

type UsageSummary struct {
	Requests         int                  `json:"requests"`
	PromptTokens     int                  `json:"promptTokens"`
	CompletionTokens int                  `json:"completionTokens"`
	ReasoningTokens  int                  `json:"reasoningTokens"`
	CacheHitTokens   int                  `json:"cacheHitTokens"`
	CacheMissTokens  int                  `json:"cacheMissTokens"`
	Estimated        bool                 `json:"estimated"`
	Cost             CostQuote            `json:"cost"`
	Sources          []UsageSourceSummary `json:"sources"`
}

type UsageSourceSummary struct {
	Source           string    `json:"source"`
	Requests         int       `json:"requests"`
	PromptTokens     int       `json:"promptTokens"`
	CompletionTokens int       `json:"completionTokens"`
	ReasoningTokens  int       `json:"reasoningTokens"`
	CacheHitTokens   int       `json:"cacheHitTokens"`
	CacheMissTokens  int       `json:"cacheMissTokens"`
	Cost             CostQuote `json:"cost"`
}

type UsageBalance struct {
	Display   string      `json:"display"`
	Available bool        `json:"available"`
	Stale     bool        `json:"stale"`
	FetchedAt string      `json:"fetchedAt,omitempty"`
	Lines     []UsageLine `json:"lines,omitempty"`
}

type UsageLine struct {
	Currency string `json:"currency"`
	Total    string `json:"total"`
	Granted  string `json:"granted,omitempty"`
}

func (c *Client) UsageReport(ctx context.Context) (UsageReport, error) {
	var out UsageReport
	err := c.do(ctx, http.MethodGet, "/session/usage", nil, &out)
	return out, err
}

func formatUsageReport(r UsageReport) string {
	lines := []string{"Session usage (so far)", "  local only · never sent to the model"}
	u := r.Usage
	if u.Requests == 0 {
		lines = append(lines, "  no model requests billed yet")
	} else {
		lines = append(lines,
			fmt.Sprintf("  requests     %d", u.Requests),
			fmt.Sprintf("  input        %d tokens (cache hit %d, miss %d)", u.PromptTokens, u.CacheHitTokens, u.CacheMissTokens),
			fmt.Sprintf("  output       %d tokens (reasoning %d)", u.CompletionTokens, u.ReasoningTokens),
		)
		if cost := usageCostText(u.Cost); cost != "" {
			lines = append(lines, "  cost         "+cost)
		} else {
			lines = append(lines, "  cost         unavailable (no price for some calls)")
		}
		if len(u.Sources) > 0 {
			lines = append(lines, "  by source:")
			for _, src := range u.Sources {
				cost := usageCostText(src.Cost)
				if cost == "" {
					cost = "unpriced"
				}
				lines = append(lines, fmt.Sprintf("    %-12s %d req · in %d · out %d · cache %d/%d · %s",
					src.Source, src.Requests, src.PromptTokens, src.CompletionTokens, src.CacheHitTokens, src.CacheMissTokens, cost))
			}
		}
	}
	switch {
	case r.Balance != nil:
		line := "  balance      " + r.Balance.Display
		if r.Balance.Stale {
			line += " (stale)"
		}
		if r.Balance.FetchedAt != "" {
			line += " · fetched " + r.Balance.FetchedAt
		}
		lines = append(lines, line)
		for _, l := range r.Balance.Lines {
			extra := ""
			if l.Granted != "" {
				extra = " (granted " + l.Granted + ")"
			}
			if l.Total != r.Balance.Display {
				lines = append(lines, fmt.Sprintf("               %s%s", l.Total, extra))
			}
		}
	case r.BalanceStatus != "":
		lines = append(lines, "  balance      "+r.BalanceStatus)
	default:
		lines = append(lines, "  balance      not configured for this provider")
	}
	return strings.Join(lines, "\n")
}

func usageCostText(q CostQuote) string {
	if !q.CostComplete {
		return ""
	}
	money := q.Original
	if q.Selected != nil {
		money = *q.Selected
	}
	amount, err := pricing.NewAmountFromString(money.Amount)
	if err != nil || amount == pricing.Zero {
		return ""
	}
	cur := pricing.NormalizeCurrency(money.Currency)
	if cur == "" {
		cur = money.Currency
	}
	return fmt.Sprintf("≈%s%s", pricing.CurrencySymbol(cur), money.Amount)
}
