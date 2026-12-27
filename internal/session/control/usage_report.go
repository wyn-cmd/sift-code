package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"reasonix/internal/contract/pricing"
	"reasonix/internal/model/billing"
)

// UsageBalanceLine is one currency in the provider wallet.
type UsageBalanceLine struct {
	Currency string `json:"currency"`
	Total    string `json:"total"`
	Granted  string `json:"granted,omitempty"`
}

// UsageBalance is the active provider's wallet as /usage shows it.
type UsageBalance struct {
	Display   string             `json:"display"`
	Available bool               `json:"available"`
	Stale     bool               `json:"stale"`
	FetchedAt string             `json:"fetchedAt,omitempty"`
	Lines     []UsageBalanceLine `json:"lines,omitempty"`
}

// UsageReport is the session's usage and wallet snapshot for /usage.
type UsageReport struct {
	Usage         UsageSummary  `json:"usage"`
	Balance       *UsageBalance `json:"balance,omitempty"`
	BalanceStatus string        `json:"balanceStatus,omitempty"`
}

// UsageReport returns this session's token and cost breakdown and the active
// provider's wallet balance. It is read-only and never enters model context.
func (c *Controller) UsageReport(ctx context.Context) UsageReport {
	if c == nil {
		return UsageReport{Usage: UsageSummary{Sources: []UsageSourceSummary{}, Cost: pricing.AggregateQuotes(nil, "")}}
	}
	display := ""
	if c.display.quoteContext != nil {
		display = c.display.quoteContext.DisplayPreference()
	}
	report := UsageReport{Usage: c.goalUsageTee.summary(display)}
	if c.balance == nil {
		report.BalanceStatus = "not configured for this provider"
		return report
	}
	reading := c.Balance(ctx)
	switch {
	case !reading.Configured:
		report.BalanceStatus = "not configured for this provider"
	case reading.Balance != nil:
		b := &UsageBalance{
			Display:   reading.Balance.DisplayForCurrency(display),
			Available: reading.Balance.Available,
			Stale:     reading.Stale(),
		}
		if !reading.At.IsZero() {
			b.FetchedAt = reading.At.UTC().Format(time.RFC3339)
		}
		for _, i := range reading.Balance.Infos {
			b.Lines = append(b.Lines, UsageBalanceLine{Currency: i.Currency, Total: i.Render(), Granted: i.RenderGranted()})
		}
		report.Balance = b
	case errors.Is(reading.Err, billing.ErrUnauthorized):
		report.BalanceStatus = "unavailable: the wallet credential was rejected"
	case errors.Is(reading.Err, billing.ErrFormatNotDeclared):
		report.BalanceStatus = "unavailable: wallet format is not declared for this endpoint"
	case errors.Is(reading.Err, billing.ErrUnreadable):
		report.BalanceStatus = "unavailable: the wallet response could not be read"
	default:
		report.BalanceStatus = "unavailable: the wallet endpoint could not be reached"
	}
	return report
}

// UsageNoticeText renders a plain-text usage summary for the Notice path used
// by frontends that submit management commands through the controller.
func (c *Controller) UsageNoticeText(ctx context.Context) string {
	report := c.UsageReport(ctx)
	var b strings.Builder
	b.WriteString("Session usage (so far)\n")
	u := report.Usage
	if u.Requests == 0 {
		b.WriteString("  no model requests billed yet\n")
	} else {
		fmt.Fprintf(&b, "  requests     %d\n", u.Requests)
		fmt.Fprintf(&b, "  input        %d tokens (cache hit %d, miss %d)\n", u.PromptTokens, u.CacheHitTokens, u.CacheMissTokens)
		fmt.Fprintf(&b, "  output       %d tokens (reasoning %d)\n", u.CompletionTokens, u.ReasoningTokens)
		if cost := formatUsageCost(u.Cost); cost != "" {
			fmt.Fprintf(&b, "  cost         %s\n", cost)
		} else {
			b.WriteString("  cost         unavailable (no price for some calls)\n")
		}
		for _, src := range u.Sources {
			cost := formatUsageCost(src.Cost)
			if cost == "" {
				cost = "unpriced"
			}
			fmt.Fprintf(&b, "  %-12s %d req · in %d · out %d · cache %d/%d · %s\n",
				src.Source, src.Requests, src.PromptTokens, src.CompletionTokens, src.CacheHitTokens, src.CacheMissTokens, cost)
		}
	}
	switch {
	case report.Balance != nil:
		line := fmt.Sprintf("  balance      %s", report.Balance.Display)
		if report.Balance.Stale {
			line += " (stale)"
		}
		b.WriteString(line + "\n")
	case report.BalanceStatus != "":
		fmt.Fprintf(&b, "  balance      %s\n", report.BalanceStatus)
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatUsageCost(q pricing.CostQuote) string {
	if !q.CostComplete {
		return ""
	}
	money := q.Original
	if q.Selected != nil {
		money = *q.Selected
	}
	if money.IsZero() {
		return ""
	}
	cur := pricing.NormalizeCurrency(money.Currency)
	if cur == "" {
		cur = money.Currency
	}
	return fmt.Sprintf("≈%s%s", pricing.CurrencySymbol(cur), money.Amount)
}
