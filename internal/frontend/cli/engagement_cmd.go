package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/assembly/boot"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

const engagementUsage = "usage: sift-code engagement <status|set KEY VALUE|clear KEY|scope list|add ENTRY...|remove ENTRY...|note TEXT|log [N]|verify [CHAIN-HEAD]|key status|public|export|import [FILE] [--force] [--signing]|forget|sign FILE|verify-report FILE [--pubkey KEY]>\nkeys: name, client, reference, authorised_by, tester, window_start, window_end, report_template, self_owned (true|false)\n       max_per_target (1 to 16; active scans against one target at once, default 2)\n       report_colour (six hex digits), report_font (a family name), report_logo (a PNG or JPEG path), report_sections (summary, scope, methodology, findings, closing in the order wanted)\n       scope       targets every active scanner may reach without asking\n       templates   list the report templates"

// engagementCommand manages the authorised test an active scan is checked
// against, & reads the ledger the host keeps of it. Settings live in the user's
// own config, which no project file can change.
func engagementCommand(args []string, stdout, stderr io.Writer) int {
	if root, err := os.Getwd(); err == nil {
		sift.UseLedgerKeyDir(root, config.EngagementDir())
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, engagementUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return engagementStatus(stdout)
	case "set":
		if len(args) < 3 {
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
		return engagementSet(args[1], strings.Join(args[2:], " "), stdout, stderr)
	case "clear":
		if len(args) != 2 {
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
		return engagementSet(args[1], "", stdout, stderr)
	case "scope":
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: engagementUsage, empty: "shared scope is empty: a target is asked about unless a scanner's own scope lists it",
			get: func(c *config.Config) *[]string { return &c.Sift.Engagement.Scope },
		})
	case "templates":
		for _, t := range sift.ReportTemplateInfo() {
			fmt.Fprintf(stdout, "%-9s %s\n", t[0], t[1])
		}
		return 0
	case "note":
		if len(args) < 2 {
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
		root, _ := os.Getwd()
		if err := sift.AppendLedgerNote(root, strings.Join(args[1:], " ")); err != nil {
			fmt.Fprintln(stderr, "engagement:", err)
			return 1
		}
		fmt.Fprintln(stdout, "note recorded on the engagement ledger")
		return 0
	case "log":
		limit := 50
		if len(args) > 1 {
			if _, err := fmt.Sscanf(args[1], "%d", &limit); err != nil || limit < 1 {
				fmt.Fprintln(stderr, engagementUsage)
				return 2
			}
		}
		return engagementLog(limit, stdout, stderr)
	case "key":
		return engagementKey(args[1:], os.Stdin, stdout, stderr)
	case "sign":
		return engagementSign(args[1:], stdout, stderr)
	case "verify-report":
		return engagementVerifyReport(args[1:], stdout, stderr)
	case "verify":
		if len(args) > 2 {
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
		return engagementVerify(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, engagementUsage)
	return 2
}

func engagementSet(key, value string, stdout, stderr io.Writer) int {
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	switch key {
	case "self_owned":
		return setSelfOwned(cfg, path, value, stdout, stderr)
	case "max_per_target":
		return setMaxPerTarget(cfg, path, value, stdout, stderr)
	}
	field := cfg.Sift.Engagement.Field(key)
	if field == nil {
		fmt.Fprintf(stderr, "engagement: unknown key %q\n%s\n", key, engagementUsage)
		return 2
	}
	if value != "" && (key == "window_start" || key == "window_end") {
		if _, err := sift.ParseWindowTime(value, key == "window_end"); err != nil {
			fmt.Fprintln(stderr, "engagement:", key+":", err)
			return 2
		}
	}
	if strings.HasPrefix(key, "report_") && key != "report_template" {
		value = strings.TrimSpace(value)
		if key == "report_logo" && value != "" {
			abs, err := filepath.Abs(value)
			if err != nil {
				fmt.Fprintln(stderr, "engagement:", err)
				return 2
			}
			value = abs
		}
		if err := sift.CheckReportBrand(key, value); err != nil {
			fmt.Fprintln(stderr, "engagement:", err)
			return 2
		}
	}
	if key == "report_template" && value != "" {
		if err := sift.CheckReportTemplate(value); err != nil {
			fmt.Fprintln(stderr, "engagement:", err)
			return 2
		}
	}
	value = strings.TrimSpace(value)
	if key == "report_template" {
		value = strings.ToLower(value)
	}
	*field = value
	if _, _, _, err := engagementSettings(cfg.Sift.Engagement).Window(); err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 2
	}
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s = %q (%s)\n", key, *field, path)
	return 0
}

func setSelfOwned(cfg *config.Config, path, value string, stdout, stderr io.Writer) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "on", "yes":
		cfg.Sift.Engagement.SelfOwned = true
	case "false", "off", "no", "":
		cfg.Sift.Engagement.SelfOwned = false
	default:
		fmt.Fprintf(stderr, "engagement: self_owned is true or false, got %q\n", value)
		return 2
	}
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	fmt.Fprintf(stdout, "self_owned = %t (%s)\n", cfg.Sift.Engagement.SelfOwned, path)
	return 0
}

// setMaxPerTarget stores the limit on active scans against one target at once; clearing it restores the default.
func setMaxPerTarget(cfg *config.Config, path, value string, stdout, stderr io.Writer) int {
	n := 0
	if v := strings.TrimSpace(value); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 || parsed > sift.MaxTargetCap {
			fmt.Fprintf(stderr, "engagement: max_per_target is a whole number from 1 to %d, got %q (clear it for the default of %d)\n", sift.MaxTargetCap, v, sift.DefaultTargetCap)
			return 2
		}
		n = parsed
	}
	cfg.Sift.Engagement.MaxPerTarget = n
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s (%s)\n", engagementSettings(cfg.Sift.Engagement).CapStatus(), path)
	return 0
}

func engagementSettings(e config.EngagementConfig) sift.EngagementSettings {
	return boot.EngagementSettingsFrom(e)
}

func engagementStatus(stdout io.Writer) int {
	cfg := config.LoadForEdit(config.UserConfigPath())
	root, _ := os.Getwd()
	fmt.Fprint(stdout, renderEngagementStatus(cfg.Sift, root, time.Now()))
	return 0
}

func renderEngagementStatus(s config.SiftConfig, root string, now time.Time) string {
	var b strings.Builder
	e := s.Engagement
	for _, k := range config.EngagementFields {
		v := *e.Field(k)
		if v == "" {
			v = "(not set)"
		}
		fmt.Fprintf(&b, "%-14s %s\n", k+":", v)
	}
	fmt.Fprintf(&b, "%-14s %t\n", "self_owned:", e.SelfOwned)
	if err := engagementSettings(e).CheckAuthorised(); err != nil {
		fmt.Fprintf(&b, "authorisation: MISSING, active scans are refused (%v)\n", err)
	} else {
		fmt.Fprintf(&b, "authorisation: %s\n", engagementSettings(e).Authority())
	}
	switch err := engagementSettings(e).CheckWindow(now); {
	case err != nil:
		fmt.Fprintf(&b, "window: CLOSED, active scans are refused (%v)\n", err)
	case e.WindowStart == "" && e.WindowEnd == "":
		b.WriteString("window: not set, so scans are not limited by time\n")
	default:
		b.WriteString("window: open now\n")
	}
	fmt.Fprintf(&b, "scope: shared %d entries, nuclei %d, nmap %d, sqli %d, ffuf %d, zap %d, netprobe %d, cloud %d, garak %d, osint %d (anything else asks a person each time)\n", len(e.Scope), len(s.Nuclei.Scope), len(s.Nmap.Scope), len(s.Sqli.Scope), len(s.Ffuf.Scope), len(s.Zap.Scope), len(s.NetProbe.Scope), len(s.Cloud.Scope), len(s.Garak.Scope), len(s.Osint.Scope))
	fmt.Fprintf(&b, "concurrency: %s\n", engagementSettings(e).CapStatus())
	if entries, check, err := sift.ReadLedger(root); err == nil {
		state := "intact"
		if !check.Intact() {
			state = "BROKEN at entry " + fmt.Sprint(check.BrokenAt)
		}
		if check.Intact() {
			state += "; " + check.KeyState()
		}
		fmt.Fprintf(&b, "ledger: %d entries in %s, %s\n", len(entries), sift.LedgerRel, state)
	}
	return b.String()
}

// engagementVerify re-derives the chain & optionally checks that a chain head
// printed in a report is one of its entries. A mismatch exits 1.
func engagementVerify(args []string, stdout, stderr io.Writer) int {
	root, _ := os.Getwd()
	entries, check, err := sift.ReadLedger(root)
	if err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	if check.Intact() {
		fmt.Fprintf(stdout, "ledger: %d entries, chain intact, head %s\n%s\n", len(entries), check.Head, check.KeyState())
	} else {
		fmt.Fprintf(stdout, "ledger: BROKEN at entry %d: %s\n", check.BrokenAt, check.Problem)
		return 1
	}
	if len(args) == 0 {
		return 0
	}
	head := strings.ToLower(strings.TrimSpace(args[0]))
	for i, e := range entries {
		if e.Hash == head {
			fmt.Fprintf(stdout, "chain head %s is entry %d of %d: the ledger still contains what the report was written from\n", head, i+1, len(entries))
			return 0
		}
	}
	fmt.Fprintf(stdout, "chain head %s is not in this ledger: it was rewritten after the report, or it belongs to another workspace\n", head)
	return 1
}

func engagementLog(limit int, stdout, stderr io.Writer) int {
	root, _ := os.Getwd()
	text, intact, err := sift.RenderLedger(root, limit)
	if err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	fmt.Fprint(stdout, text)
	if !intact {
		return 1
	}
	return 0
}
