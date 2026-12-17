package sift

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	automatedStagnationRepeats = 3
	automatedGuardListMax      = 12
)

// AutomatedGateConstant is a route where different inputs returned one identical
// output hash, so more value sweeps are blocked until new evidence is recorded.
type AutomatedGateConstant struct {
	Tool, Target, Hash string
	Inputs, LastSeq    int
}

// AutomatedStagnation is a route retried without any new fact, finding, evidence,
// or coverage since those attempts began.
type AutomatedStagnation struct {
	Tool, Target string
	Attempts     int
	LastSeq      int
}

// AutomatedEnvironmentalFailure is an environment-side failure that needs one
// operator action instead of more automated retries.
type AutomatedEnvironmentalFailure struct {
	Tool, Target, Category, Detail, Command string
	LastSeq                                 int
}

// AutomatedObservationBlindspot is a scoped negative observation with unfilled dimensions.
type AutomatedObservationBlindspot struct {
	Seq  int
	Data AutomatedData
}

// AutomatedGuardReport is the deterministic guard state derived from the ledger.
type AutomatedGuardReport struct {
	GateConstants []AutomatedGateConstant
	Stagnation    []AutomatedStagnation
	Environmental []AutomatedEnvironmentalFailure
	Blindspots    []AutomatedObservationBlindspot
}

// AutomatedGuardReportFor derives the guard report for one automated run.
func AutomatedGuardReportFor(root, runID string) (AutomatedGuardReport, error) {
	entries, _, err := ReadLedger(root)
	if err != nil {
		return AutomatedGuardReport{}, err
	}
	return automatedGuardReportFromEntries(entries, runID), nil
}

func automatedGuardReportFromEntries(entries []LedgerEntry, runID string) AutomatedGuardReport {
	var report AutomatedGuardReport
	if strings.TrimSpace(runID) == "" {
		return report
	}
	runEntries := filterAutomatedRun(entries, runID)
	lastProgress := automatedLastProgressSeq(runEntries)
	recent := make([]LedgerEntry, 0, len(runEntries))
	for _, e := range runEntries {
		switch e.Kind {
		case LedgerStep:
			if e.Seq > lastProgress {
				recent = append(recent, e)
			}
			if env := automatedEnvironmentalFailure(e); env != nil {
				report.Environmental = append(report.Environmental, *env)
			}
		case LedgerObservationNegative:
			if d, err := decodeAutomatedData(e.Data); err == nil && len(d.UntestedDimensions) > 0 {
				report.Blindspots = append(report.Blindspots, AutomatedObservationBlindspot{Seq: e.Seq, Data: d})
			}
		}
	}
	collectAutomatedRouteGuards(recent, &report)
	if len(report.Blindspots) > automatedGuardListMax {
		report.Blindspots = report.Blindspots[:automatedGuardListMax]
	}
	return report
}

func automatedLastProgressSeq(runEntries []LedgerEntry) int {
	last := 0
	for _, e := range runEntries {
		switch e.Kind {
		case LedgerFact, LedgerFinding, LedgerEvidence, LedgerCoverage:
			if e.Seq > last {
				last = e.Seq
			}
		}
	}
	return last
}

func collectAutomatedRouteGuards(steps []LedgerEntry, report *AutomatedGuardReport) {
	routes := map[string][]LedgerEntry{}
	var order []string
	for _, e := range steps {
		key := automatedRouteKey(e.Tool, e.Subject)
		if _, ok := routes[key]; !ok {
			order = append(order, key)
		}
		routes[key] = append(routes[key], e)
	}
	for _, key := range order {
		group := routes[key]
		if g, ok := automatedGateConstant(group); ok {
			report.GateConstants = append(report.GateConstants, g)
		}
		if s, ok := automatedStagnationForRoute(group); ok {
			report.Stagnation = append(report.Stagnation, s)
		}
	}
}

func automatedRouteKey(toolName, target string) string {
	return strings.ToLower(strings.TrimSpace(toolName)) + "\x00" + strings.ToLower(strings.TrimSpace(target))
}

func automatedGateConstant(group []LedgerEntry) (AutomatedGateConstant, bool) {
	type bucket struct {
		args   map[string]bool
		inputs int
		seq    int
	}
	byHash := map[string]*bucket{}
	var order []string
	for _, e := range group {
		if e.OutputSHA256 == "" || e.Result == "error" {
			continue
		}
		b := byHash[e.OutputSHA256]
		if b == nil {
			b = &bucket{args: map[string]bool{}}
			byHash[e.OutputSHA256] = b
			order = append(order, e.OutputSHA256)
		}
		if _, seen := b.args[e.Args]; !seen {
			b.args[e.Args] = true
			b.inputs++
		}
		if e.Seq > b.seq {
			b.seq = e.Seq
		}
	}
	for _, hash := range order {
		b := byHash[hash]
		if b.inputs < 2 {
			continue
		}
		first := group[0]
		return AutomatedGateConstant{
			Tool: first.Tool, Target: first.Subject, Hash: hash,
			Inputs: b.inputs, LastSeq: b.seq,
		}, true
	}
	return AutomatedGateConstant{}, false
}

func automatedStagnationForRoute(group []LedgerEntry) (AutomatedStagnation, bool) {
	if len(group) < automatedStagnationRepeats {
		return AutomatedStagnation{}, false
	}
	last := group[len(group)-1]
	return AutomatedStagnation{
		Tool: last.Tool, Target: last.Subject, Attempts: len(group), LastSeq: last.Seq,
	}, true
}

func automatedEnvironmentalFailure(e LedgerEntry) *AutomatedEnvironmentalFailure {
	if e.Kind != LedgerStep || e.Result != "error" {
		return nil
	}
	text := strings.TrimSpace(e.Detail)
	if text == "" {
		text = strings.TrimSpace(e.Output)
	}
	category, command := environmentalFailureCategory(text)
	if category == "" {
		return nil
	}
	return &AutomatedEnvironmentalFailure{
		Tool: e.Tool, Target: e.Subject, Category: category,
		Detail: oneLine(text, 240), Command: command, LastSeq: e.Seq,
	}
}

func environmentalFailureCategory(text string) (category, command string) {
	low := strings.ToLower(text)
	switch {
	case containsAnyFold(low, "executable file not found", "not found in $path", "command not found", "no such file or directory", "not installed", "does not exist"):
		return "missing_binary", "sift-code doctor sift"
	case containsAnyFold(low, "x509:", "certificate", "tls:", "proxyconnect", "proxy authentication", "signed certificate", "self-signed"):
		return "tls_or_proxy", "sift-code doctor sift"
	case containsAnyFold(low, "operation not permitted", "permission denied", "read-only file system", "blocked by sandbox", "sandbox", "egress", "not allowed"):
		return "sandbox_or_permission", "sift-code doctor sift"
	case containsAnyFold(low, "network is unreachable", "no route to host", "connection refused", "i/o timeout", "dial tcp"):
		return "network_path", "sift-code doctor sift"
	}
	return "", ""
}

func containsAnyFold(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// automatedNegativeCovers reports whether an exact (host, path, method, actor)
// tuple is closed by a recorded negative observation. A different tuple, or a
// dimension the observation itself leaves untested, stays open.
func automatedNegativeCovers(entries []LedgerEntry, runID, host, path, method, actor string) (bool, int) {
	host = strings.ToLower(strings.TrimSpace(host))
	path = strings.TrimSpace(path)
	method = strings.ToUpper(strings.TrimSpace(method))
	actor = strings.TrimSpace(actor)
	for _, e := range filterAutomatedRun(entries, runID) {
		if e.Kind != LedgerObservationNegative {
			continue
		}
		d, err := decodeAutomatedData(e.Data)
		if err != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(d.Host), host) ||
			strings.TrimSpace(d.Path) != path ||
			strings.ToUpper(strings.TrimSpace(d.Method)) != method ||
			strings.TrimSpace(d.Actor) != actor {
			continue
		}
		if automatedDimensionListed(d.UntestedDimensions, host, path, method, actor) {
			continue
		}
		return true, e.Seq
	}
	return false, 0
}

func automatedDimensionListed(dims []string, host, path, method, actor string) bool {
	for _, dim := range dims {
		v := strings.ToLower(strings.TrimSpace(dim))
		switch {
		case v == "":
		case strings.EqualFold(v, host) || strings.EqualFold(v, path) || strings.EqualFold(v, method) || strings.EqualFold(v, actor):
			return true
		}
	}
	return false
}

// automatedToolBlock blocks a sift tool call in an automated run when the
// derived guards say the route is a constant gate, stagnating, or blocked by an
// environmental failure.
func automatedToolBlock(root, runID, toolName string, args json.RawMessage) string {
	report, err := AutomatedGuardReportFor(root, runID)
	if err != nil {
		return ""
	}
	target := ledgerSubject(args)
	for _, f := range report.Environmental {
		if automatedGuardMatches(f.Tool, f.Target, toolName, target) {
			return fmt.Sprintf("automated guard blocked %s on %s: environmental failure (%s: %s). Stop retrying; ask the operator to run: %s",
				f.Tool, f.Target, f.Category, f.Detail, f.Command)
		}
	}
	for _, f := range report.GateConstants {
		if automatedGuardMatches(f.Tool, f.Target, toolName, target) {
			return fmt.Sprintf("automated guard blocked %s on %s: gate_constant — %d different inputs returned identical output %s. Do not sweep more values; switch hypothesis class or record new evidence with automated_record before retrying",
				f.Tool, f.Target, f.Inputs, shortAutomatedHash(f.Hash))
		}
	}
	for _, f := range report.Stagnation {
		if automatedGuardMatches(f.Tool, f.Target, toolName, target) {
			return fmt.Sprintf("automated guard blocked %s on %s: stagnation — %d attempts since the last new fact/finding/evidence/coverage. Try a different route or record a fact/finding/evidence with automated_record before retrying",
				f.Tool, f.Target, f.Attempts)
		}
	}
	return ""
}

func automatedGuardMatches(guardTool, guardTarget, toolName, target string) bool {
	return strings.EqualFold(strings.TrimSpace(guardTool), strings.TrimSpace(toolName)) &&
		strings.EqualFold(strings.TrimSpace(guardTarget), strings.TrimSpace(target))
}

func shortAutomatedHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

// AutomatedGuardText renders the guard warnings for the automated turn tail.
func AutomatedGuardText(root, runID string) string {
	report, err := AutomatedGuardReportFor(root, runID)
	if err != nil {
		return ""
	}
	return report.Text()
}

// Text renders the deterministic guard warnings, empty when nothing is flagged.
func (r AutomatedGuardReport) Text() string {
	var b strings.Builder
	if len(r.GateConstants) > 0 {
		b.WriteString("gate_constant warnings (do not sweep more values on these routes):\n")
		for _, f := range r.GateConstants {
			fmt.Fprintf(&b, "- %s on %s: %d distinct inputs returned identical output %s\n", f.Tool, f.Target, f.Inputs, shortAutomatedHash(f.Hash))
		}
	}
	if len(r.Stagnation) > 0 {
		b.WriteString("stagnation warnings (no new fact/finding/evidence/coverage since these attempts began):\n")
		for _, f := range r.Stagnation {
			fmt.Fprintf(&b, "- %s on %s: %d attempts; change route or record new evidence\n", f.Tool, f.Target, f.Attempts)
		}
	}
	if len(r.Environmental) > 0 {
		b.WriteString("environmental failures (stop retrying; ask the operator):\n")
		for _, f := range r.Environmental {
			fmt.Fprintf(&b, "- %s on %s: %s — %s. Operator command: %s\n", f.Tool, f.Target, f.Category, f.Detail, f.Command)
		}
	}
	if len(r.Blindspots) > 0 {
		b.WriteString("open observation blind spots (a negative observation closes only its exact tuple):\n")
		for _, f := range r.Blindspots {
			fmt.Fprintf(&b, "- observation #%d host=%s path=%s method=%s actor=%s untested: %s\n",
				f.Seq, f.Data.Host, f.Data.Path, f.Data.Method, f.Data.Actor, strings.Join(f.Data.UntestedDimensions, "; "))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
