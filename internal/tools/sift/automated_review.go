package sift

import (
	"fmt"
	"strings"
)

// AutomatedReviewIssue is one reason the adversarial reviewer refuses to
// support automated goal completion.
type AutomatedReviewIssue struct {
	Code   string
	Detail string
}

// AutomatedReviewResult is the host-side adversarial review of one run's
// ledger graph. It fails closed when a finding is version-only, lacks verified
// evidence, coverage is left open, or a closed hypothesis direction is retried
// without reopening evidence.
type AutomatedReviewResult struct {
	Issues []AutomatedReviewIssue
}

// OK reports whether the reviewer supports completion.
func (r AutomatedReviewResult) OK() bool { return len(r.Issues) == 0 }

// Reason renders the rejection for the goal continuation or ledger.
func (r AutomatedReviewResult) Reason() string {
	if r.OK() {
		return ""
	}
	parts := make([]string, 0, len(r.Issues))
	for _, i := range r.Issues {
		parts = append(parts, i.Code+": "+i.Detail)
	}
	return "adversarial review rejected completion: " + strings.Join(parts, "; ")
}

// AutomatedAdversarialReview checks one automated run's structured graph
// before the host accepts completion. The five-axis gate is enforced through
// the structure the host can check: executed proof basis, verified evidence
// hashes, closed discovery coverage, and no closed-hypothesis retries.
func AutomatedAdversarialReview(root, runID string) AutomatedReviewResult {
	entries, check, err := ReadLedger(root)
	if err != nil {
		return AutomatedReviewResult{Issues: []AutomatedReviewIssue{{Code: "ledger_unreadable", Detail: err.Error()}}}
	}
	if len(entries) > 0 && !check.Intact() {
		return AutomatedReviewResult{Issues: []AutomatedReviewIssue{{Code: "ledger_chain",
			Detail: fmt.Sprintf("broken at entry %d: %s", check.BrokenAt, check.Problem)}}}
	}
	if strings.TrimSpace(runID) == "" {
		return AutomatedReviewResult{}
	}
	return automatedAdversarialReviewEntries(filterAutomatedRun(entries, runID))
}

func automatedAdversarialReviewEntries(runEntries []LedgerEntry) AutomatedReviewResult {
	var issues []AutomatedReviewIssue
	add := func(code, detail string) {
		issues = append(issues, AutomatedReviewIssue{Code: code, Detail: detail})
	}
	for _, e := range runEntries {
		switch e.Kind {
		case LedgerFinding:
			reviewAutomatedFinding(runEntries, e, add)
		case LedgerCoverage:
			reviewAutomatedCoverage(e, add)
		case LedgerObservationNegative:
			reviewAutomatedObservation(e, add)
		case LedgerTestObject:
			reviewAutomatedTestObject(e, add)
		}
	}
	reviewAutomatedHypothesisRetries(runEntries, add)
	return AutomatedReviewResult{Issues: issues}
}

func reviewAutomatedFinding(runEntries []LedgerEntry, finding LedgerEntry, add func(string, string)) {
	d, err := decodeAutomatedData(finding.Data)
	if err != nil {
		add("missing_evidence", fmt.Sprintf("finding #%d has no structured data", finding.Seq))
		return
	}
	switch strings.ToLower(strings.TrimSpace(d.ProofBasis)) {
	case "executed-live", "executed-lab":
	case "static-analysis-unexecuted", "":
		add("version_only", fmt.Sprintf("finding #%d has no executed proof basis (proof_basis=%q); a version or static match is a hypothesis, not a finding", finding.Seq, d.ProofBasis))
	default:
		add("version_only", fmt.Sprintf("finding #%d has an unsupported proof basis %q", finding.Seq, d.ProofBasis))
	}
	if len(d.Evidence) == 0 || len(d.EvidenceHashes) != len(d.Evidence) {
		add("missing_evidence", fmt.Sprintf("finding #%d has no verifiable evidence hash", finding.Seq))
		return
	}
	for i, ref := range d.Evidence {
		hash := strings.TrimSpace(d.EvidenceHashes[i])
		if !automatedValidHash(hash) {
			add("missing_evidence", fmt.Sprintf("finding #%d evidence[%d] is unhashable", finding.Seq, i))
			continue
		}
		src, resolved, err := resolveAutomatedEvidenceRef(runEntries, ref)
		if err != nil {
			add("missing_evidence", fmt.Sprintf("finding #%d evidence[%d]: %v", finding.Seq, i, err))
			continue
		}
		if resolved != hash {
			add("missing_evidence", fmt.Sprintf("finding #%d evidence[%d] hash does not match its ledger record", finding.Seq, i))
			continue
		}
		if ok, _ := automatedVerifiedSource(runEntries, src, automatedEvidenceDepth); !ok {
			add("missing_evidence", fmt.Sprintf("finding #%d evidence[%d] does not resolve to a verified ledger artifact hash or recorded verified tool-output step", finding.Seq, i))
		}
	}
}

func reviewAutomatedCoverage(e LedgerEntry, add func(string, string)) {
	d, err := decodeAutomatedData(e.Data)
	if err != nil {
		add("unclosed_coverage", fmt.Sprintf("coverage #%d has no structured data", e.Seq))
		return
	}
	missing := coverageMissingFields(d)
	if len(missing) > 0 {
		add("unclosed_coverage", fmt.Sprintf("coverage #%d is missing %s", e.Seq, strings.Join(missing, ", ")))
	}
}

func coverageMissingFields(d AutomatedData) []string {
	var missing []string
	for name, val := range map[string]string{
		"surface": d.Surface, "wordlist_run": d.WordlistRun, "nested_paths": d.NestedPaths,
		"parameters_tested": d.ParametersTested, "method_matrix": d.MethodMatrix,
		"static_docs_js_reviewed": d.StaticDocsJS,
	} {
		if strings.TrimSpace(val) == "" {
			missing = append(missing, name)
		}
	}
	return sortedStrings(missing)
}

func reviewAutomatedObservation(e LedgerEntry, add func(string, string)) {
	d, err := decodeAutomatedData(e.Data)
	if err != nil || len(d.UntestedDimensions) == 0 {
		return
	}
	add("unclosed_coverage", fmt.Sprintf("observation #%d leaves untested dimensions: %s", e.Seq, strings.Join(d.UntestedDimensions, "; ")))
}

func reviewAutomatedTestObject(e LedgerEntry, add func(string, string)) {
	d, err := decodeAutomatedData(e.Data)
	if err != nil || !strings.EqualFold(strings.TrimSpace(d.Status), "created") {
		return
	}
	add("test_object_uncleaned", fmt.Sprintf("test_object #%d was created and has no matching cleaned record: %s", e.Seq, strings.Join(d.Identifiers, ", ")))
}

func reviewAutomatedHypothesisRetries(runEntries []LedgerEntry, add func(string, string)) {
	statusByID := map[int]string{}
	dirByID := map[int]string{}
	closedDir := map[string]int{}
	for _, e := range runEntries {
		switch e.Kind {
		case LedgerHypothesis:
			d, err := decodeAutomatedData(e.Data)
			if err != nil {
				continue
			}
			id := d.HypothesisID
			if id == 0 {
				id = e.Seq
			}
			dir := normalizeAutomatedDirection(firstNonEmpty(d.Direction, d.Hypothesis))
			if dir == "" {
				dir = dirByID[id]
			}
			status := strings.ToLower(strings.TrimSpace(d.Status))
			if status == "" {
				status = statusByID[id]
			}
			prev, existed := statusByID[id]
			if existed && prev == "closed" && status == "open" {
				if strings.TrimSpace(d.NewEvidence) == "" || strings.TrimSpace(d.ReopenReason) == "" {
					add("duplicate_closed_hypothesis", fmt.Sprintf("hypothesis #%d reopened without new evidence and reason", id))
				} else {
					delete(closedDir, dir)
				}
			} else if !existed {
				if cid, ok := closedDir[dir]; ok && dir != "" && status != "closed" {
					if strings.TrimSpace(d.NewEvidence) == "" || strings.TrimSpace(d.ReopenReason) == "" {
						add("duplicate_closed_hypothesis", fmt.Sprintf("new hypothesis #%d retries closed hypothesis #%d for direction %q without reopen evidence", id, cid, dir))
					}
				}
			}
			statusByID[id], dirByID[id] = status, dir
			if status == "closed" && dir != "" {
				closedDir[dir] = id
			}
		case LedgerAttempt:
			d, err := decodeAutomatedData(e.Data)
			if err != nil {
				continue
			}
			dir := normalizeAutomatedDirection(firstNonEmpty(d.Direction, d.Hypothesis))
			if d.HypothesisID > 0 && statusByID[d.HypothesisID] == "closed" {
				add("duplicate_closed_hypothesis", fmt.Sprintf("attempt #%d retries closed hypothesis #%d without reopen evidence", e.Seq, d.HypothesisID))
				continue
			}
			if cid, ok := closedDir[dir]; ok && dir != "" {
				add("duplicate_closed_hypothesis", fmt.Sprintf("attempt #%d retries closed hypothesis #%d for direction %q without reopen evidence", e.Seq, cid, dir))
			}
		}
	}
}
