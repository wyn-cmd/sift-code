package sift

import (
	"fmt"
	"strconv"
	"strings"
)

type automatedLimitsView struct {
	Steps, Tokens int
	Cost          float64
	Wall          string
}

type automatedSpendView struct {
	Steps, Tokens int
	Cost          float64
}

func parseAutomatedLimits(detail string) (automatedLimitsView, bool) {
	var l automatedLimitsView
	_, err := fmt.Sscanf(strings.TrimSpace(detail), "limits steps=%d tokens=%d cost=%f wall=%s", &l.Steps, &l.Tokens, &l.Cost, &l.Wall)
	return l, err == nil
}

func parseAutomatedSpend(detail string) (automatedSpendView, bool) {
	var s automatedSpendView
	_, err := fmt.Sscanf(strings.TrimSpace(detail), "spent tokens=%d cost=%f steps=%d", &s.Tokens, &s.Cost, &s.Steps)
	return s, err == nil
}

func automatedRunIDFor(entries []LedgerEntry, runID string) string {
	if strings.TrimSpace(runID) != "" {
		return strings.TrimSpace(runID)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Kind == LedgerAutomated && e.Tool == "start" && e.RunID != "" {
			return e.RunID
		}
	}
	return ""
}

type automatedState struct {
	runID                                string
	start, stop                          *LedgerEntry
	limits                               automatedLimitsView
	spend                                automatedSpendView
	hypStates                            map[int]*AutomatedData
	hypOrder                             []int
	observations, coverages, assets      []*LedgerEntry
	facts, evidences, findings, attempts []*LedgerEntry
	retests                              []*LedgerEntry
	threatModels, threatAmendments       []*LedgerEntry
	testObjects                          []*LedgerEntry
}

func collectAutomatedState(runEntries []LedgerEntry) *automatedState {
	st := &automatedState{hypStates: map[int]*AutomatedData{}}
	stepsCounted := 0
	for i := range runEntries {
		e := &runEntries[i]
		switch e.Kind {
		case LedgerAutomated:
			collectAutomatedLifecycle(st, e)
		case LedgerStep:
			stepsCounted++
		case LedgerHypothesis:
			collectAutomatedHypothesis(st, e)
		case LedgerObservationNegative:
			st.observations = append(st.observations, e)
		case LedgerCoverage:
			st.coverages = append(st.coverages, e)
		case LedgerAsset:
			st.assets = append(st.assets, e)
		case LedgerFact:
			st.facts = append(st.facts, e)
		case LedgerEvidence:
			st.evidences = append(st.evidences, e)
		case LedgerFinding:
			st.findings = append(st.findings, e)
		case LedgerAttempt:
			st.attempts = append(st.attempts, e)
		case LedgerRetest:
			st.retests = append(st.retests, e)
		case LedgerThreatModel:
			st.threatModels = append(st.threatModels, e)
		case LedgerThreatModelAmend:
			st.threatAmendments = append(st.threatAmendments, e)
		case LedgerTestObject:
			st.testObjects = append(st.testObjects, e)
		}
	}
	if st.spend.Steps == 0 {
		st.spend.Steps = stepsCounted
	}
	return st
}

func collectAutomatedLifecycle(st *automatedState, e *LedgerEntry) {
	switch e.Tool {
	case "start":
		st.start = e
		if l, ok := parseAutomatedLimits(e.Detail); ok {
			st.limits = l
		}
	case "stop":
		st.stop = e
	case "budget":
		if s, ok := parseAutomatedSpend(e.Detail); ok {
			st.spend = s
		}
	}
}

func collectAutomatedHypothesis(st *automatedState, e *LedgerEntry) {
	d, err := decodeAutomatedData(e.Data)
	if err != nil {
		return
	}
	if d.HypothesisID > 0 {
		if cur, ok := st.hypStates[d.HypothesisID]; ok {
			id := d.HypothesisID
			*cur = d
			cur.HypothesisID = id
			return
		}
	}
	copy := d
	st.hypStates[e.Seq] = &copy
	st.hypOrder = append(st.hypOrder, e.Seq)
}

// renderAutomatedState projects a run's structured working memory from the
// existing engagement ledger without adding a second store.
func renderAutomatedState(entries []LedgerEntry, check LedgerCheck, runID string) string {
	runID = automatedRunIDFor(entries, runID)
	if runID == "" {
		return "engagement_log: no automated run is recorded in this workspace.\n"
	}
	runEntries := filterAutomatedRun(entries, runID)
	if len(runEntries) == 0 {
		return fmt.Sprintf("engagement_log: automated run %q has no ledger entries.\n", runID)
	}
	st := collectAutomatedState(runEntries)
	var b strings.Builder
	renderAutomatedHeader(&b, runID, check, st)
	renderAutomatedThreatModel(&b, st)
	renderAutomatedTestObjects(&b, st)
	renderAutomatedHypotheses(&b, st)
	renderAutomatedFindings(&b, st)
	renderAutomatedEvidence(&b, st)
	renderAutomatedDeadEnds(&b, st)
	renderAutomatedCoverage(&b, st)
	renderAutomatedRetests(&b, st)
	renderAutomatedGraph(&b, st)
	return b.String()
}

func filterAutomatedRun(entries []LedgerEntry, runID string) []LedgerEntry {
	out := make([]LedgerEntry, 0, len(entries))
	for _, e := range entries {
		if e.RunID == runID {
			out = append(out, e)
		}
	}
	return out
}

func renderAutomatedHeader(b *strings.Builder, runID string, check LedgerCheck, st *automatedState) {
	ack, goal := "", ""
	if st.start != nil {
		ack, goal = st.start.AckName, st.start.Subject
	}
	status := "active"
	if st.stop != nil {
		status = "stopped: " + st.stop.Result
	}
	fmt.Fprintf(b, "automated_state: run %s acknowledged_by=%q goal=%q status=%s\n", runID, ack, goal, status)
	if st.limits.Steps > 0 || st.limits.Tokens > 0 || st.limits.Cost > 0 || st.limits.Wall != "" {
		fmt.Fprintf(b, "limits: steps=%d tokens=%d cost=%.2f wall=%s\n", st.limits.Steps, st.limits.Tokens, st.limits.Cost, st.limits.Wall)
		fmt.Fprintf(b, "spent: steps=%d tokens=%d cost=%.4f; remaining: steps=%d tokens=%d cost=%.4f\n",
			st.spend.Steps, st.spend.Tokens, st.spend.Cost,
			max(st.limits.Steps-st.spend.Steps, 0), max(st.limits.Tokens-st.spend.Tokens, 0), max(st.limits.Cost-st.spend.Cost, 0))
	} else {
		fmt.Fprintf(b, "spent: steps=%d tokens=%d cost=%.4f\n", st.spend.Steps, st.spend.Tokens, st.spend.Cost)
	}
	if check.Intact() {
		fmt.Fprintf(b, "integrity: intact; %s\n", check.KeyState())
	} else {
		fmt.Fprintf(b, "integrity: BROKEN at entry %d: %s. Do not rely on entries from there on.\n", check.BrokenAt, check.Problem)
	}
}

func renderAutomatedThreatModel(b *strings.Builder, st *automatedState) {
	b.WriteString("\nthreat model:\n")
	if len(st.threatModels) == 0 {
		b.WriteString("- none\n")
	} else {
		e := st.threatModels[len(st.threatModels)-1]
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d %s\n", e.Seq, firstNonEmpty(d.Summary, "shared threat model"))
		fmt.Fprintf(b, "  overview: %s\n", d.Overview)
		fmt.Fprintf(b, "  trust_boundaries: %s\n", d.TrustBoundaries)
		fmt.Fprintf(b, "  attack_surface: %s\n", d.AttackSurface)
		fmt.Fprintf(b, "  severity_calibration: %s\n", d.SeverityCalibration)
	}
	for _, e := range st.threatAmendments {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- amendment #%d: %s - %s\n", e.Seq, d.Summary, d.Detail)
	}
}

func renderAutomatedTestObjects(b *strings.Builder, st *automatedState) {
	fmt.Fprintf(b, "\ntest objects created on target: %d\n", len(st.testObjects))
	if len(st.testObjects) == 0 {
		b.WriteString("- none\n")
		return
	}
	for _, e := range st.testObjects {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d [%s] %s: %s (type=%s)", e.Seq, firstNonEmpty(d.Status, "created"), strings.Join(d.Identifiers, ", "), d.Summary, firstNonEmpty(d.ObjectType, "object"))
		if d.Detail != "" {
			b.WriteString(" - " + d.Detail)
		}
		b.WriteString("\n")
	}
}

func renderAutomatedHypotheses(b *strings.Builder, st *automatedState) {
	open, closed := 0, 0
	for _, id := range st.hypOrder {
		if st.hypStates[id].Status == "closed" {
			closed++
		} else {
			open++
		}
	}
	fmt.Fprintf(b, "\nhypotheses: %d open, %d closed\n", open, closed)
	for _, id := range st.hypOrder {
		d := st.hypStates[id]
		fmt.Fprintf(b, "- #%d [%s] %s", id, d.Status, d.Hypothesis)
		if d.Direction != "" {
			b.WriteString(" (direction=" + d.Direction + ")")
		}
		if d.Status == "closed" && d.CloseReason != "" {
			b.WriteString(" close_reason=" + d.CloseReason)
		}
		if d.NewEvidence != "" {
			b.WriteString(" new_evidence=" + d.NewEvidence)
		}
		b.WriteString("\n")
	}
}

func renderAutomatedFindings(b *strings.Builder, st *automatedState) {
	b.WriteString("\nfindings:\n")
	if len(st.findings) == 0 {
		b.WriteString("- none\n")
		return
	}
	for _, e := range st.findings {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d %s", e.Seq, d.Summary)
		if d.ProofBasis != "" {
			b.WriteString(" proof_basis=" + d.ProofBasis)
		}
		if d.Confidence != "" {
			b.WriteString(" confidence=" + d.Confidence)
		}
		if len(d.Evidence) > 0 {
			b.WriteString(" evidence=[" + strings.Join(d.Evidence, ", ") + "]")
		}
		if len(d.EvidenceHashes) > 0 {
			b.WriteString(" hashes=[" + strings.Join(d.EvidenceHashes, ", ") + "]")
		}
		b.WriteString("\n")
	}
}

func renderAutomatedEvidence(b *strings.Builder, st *automatedState) {
	b.WriteString("\nevidence:\n")
	if len(st.evidences) == 0 {
		b.WriteString("- none\n")
		return
	}
	for _, e := range st.evidences {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d ref=%s sha256=%s", e.Seq, firstNonEmpty(d.Ref, d.Summary), automatedEntryHash(*e))
		if e.Artifact != "" {
			b.WriteString(" artifact=" + e.Artifact)
		}
		b.WriteString("\n")
	}
}

func renderAutomatedDeadEnds(b *strings.Builder, st *automatedState) {
	b.WriteString("\ndead ends / negative observations:\n")
	count := 0
	for _, id := range st.hypOrder {
		d := st.hypStates[id]
		if d.Status != "closed" {
			continue
		}
		count++
		fmt.Fprintf(b, "- hypothesis #%d closed: %s (reason=%s)\n", id, firstNonEmpty(d.Direction, d.Hypothesis), d.CloseReason)
	}
	for _, e := range st.observations {
		count++
		b.WriteString(renderAutomatedObservationLine(e))
	}
	if count == 0 {
		b.WriteString("- none\n")
	}
}

func renderAutomatedObservationLine(e *LedgerEntry) string {
	d, _ := decodeAutomatedData(e.Data)
	scope := []string{"host=" + d.Host}
	if d.Path != "" {
		scope = append(scope, "path="+d.Path)
	}
	if d.Method != "" {
		scope = append(scope, "method="+d.Method)
	}
	if d.Actor != "" {
		scope = append(scope, "actor="+d.Actor)
	}
	if d.StatusCode != 0 {
		scope = append(scope, "status="+strconv.Itoa(d.StatusCode))
	}
	if d.Outcome != "" {
		scope = append(scope, "outcome="+d.Outcome)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "- observation #%d (%s)", e.Seq, strings.Join(scope, ", "))
	if len(d.UntestedDimensions) > 0 {
		b.WriteString(" untested: " + strings.Join(d.UntestedDimensions, "; "))
	}
	if d.Summary != "" {
		b.WriteString(" — " + d.Summary)
	}
	b.WriteString("\n")
	return b.String()
}

func renderAutomatedCoverage(b *strings.Builder, st *automatedState) {
	fmt.Fprintf(b, "\ncoverage records: %d\n", len(st.coverages))
	for _, e := range st.coverages {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d surface=%s risk_area=%s vector=%s\n", e.Seq, d.Surface, d.RiskArea, d.Vector)
	}
	b.WriteString("open coverage gaps (untested dimensions):\n")
	gaps := 0
	for _, e := range st.observations {
		d, _ := decodeAutomatedData(e.Data)
		if len(d.UntestedDimensions) == 0 {
			continue
		}
		gaps++
		fmt.Fprintf(b, "- observation #%d host=%s path=%s method=%s actor=%s untested: %s\n",
			e.Seq, d.Host, d.Path, d.Method, d.Actor, strings.Join(d.UntestedDimensions, "; "))
	}
	if gaps == 0 {
		b.WriteString("- none\n")
	}
}

func renderAutomatedRetests(b *strings.Builder, st *automatedState) {
	fmt.Fprintf(b, "retests: %d\n", len(st.retests))
	for _, e := range st.retests {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d verdict=%s requests=%d responses=%d controls=%d %s\n",
			e.Seq, d.Verdict, len(d.Requests), len(d.Responses), len(d.Controls), d.Summary)
	}
}

func renderAutomatedGraph(b *strings.Builder, st *automatedState) {
	fmt.Fprintf(b, "\nassets: %d\n", len(st.assets))
	for _, e := range st.assets {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d %s (%s)\n", e.Seq, firstNonEmpty(d.AssetKey, e.Subject), d.AssetType)
	}
	fmt.Fprintf(b, "facts: %d\n", len(st.facts))
	for _, e := range st.facts {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d %s\n", e.Seq, firstNonEmpty(d.Summary, e.Subject))
	}
	fmt.Fprintf(b, "attempts: %d\n", len(st.attempts))
	startIdx := max(len(st.attempts)-12, 0)
	for _, e := range st.attempts[startIdx:] {
		d, _ := decodeAutomatedData(e.Data)
		fmt.Fprintf(b, "- #%d outcome=%s %s\n", e.Seq, firstNonEmpty(d.Outcome, e.Outcome), e.Detail)
	}
}
