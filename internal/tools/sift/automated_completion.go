package sift

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const automatedEvidenceDepth = 4

// AutomatedCompletionGate returns "" when the run's findings are backed by
// host-verifiable ledger evidence and the chain is intact; otherwise it returns
// the reason goal completion must be refused.
func AutomatedCompletionGate(root, runID string) string {
	entries, check, err := ReadLedger(root)
	if err != nil {
		return fmt.Sprintf("ledger cannot be read: %v", err)
	}
	if len(entries) > 0 && !check.Intact() {
		return fmt.Sprintf("ledger chain is broken at entry %d: %s; completion refused", check.BrokenAt, check.Problem)
	}
	if strings.TrimSpace(runID) == "" {
		return ""
	}
	runEntries := filterAutomatedRun(entries, runID)
	for _, e := range runEntries {
		if e.Kind != LedgerFinding {
			continue
		}
		if reason := automatedFindingGateReason(runEntries, e); reason != "" {
			return reason
		}
	}
	if review := AutomatedAdversarialReview(root, runID); !review.OK() {
		return review.Reason()
	}
	return ""
}

func automatedFindingGateReason(runEntries []LedgerEntry, finding LedgerEntry) string {
	d, err := decodeAutomatedData(finding.Data)
	if err != nil {
		return fmt.Sprintf("finding #%d has invalid structured data", finding.Seq)
	}
	if len(d.Evidence) == 0 {
		return fmt.Sprintf("finding #%d cites no evidence", finding.Seq)
	}
	if len(d.EvidenceHashes) != len(d.Evidence) {
		return fmt.Sprintf("finding #%d has unhashable evidence", finding.Seq)
	}
	nonTarget := 0
	for i, ref := range d.Evidence {
		hash := strings.TrimSpace(d.EvidenceHashes[i])
		if !automatedValidHash(hash) {
			return fmt.Sprintf("finding #%d evidence[%d] is unhashable", finding.Seq, i)
		}
		src, resolved, err := resolveAutomatedEvidenceRef(runEntries, ref)
		if err != nil {
			return fmt.Sprintf("finding #%d evidence[%d]: %v", finding.Seq, i, err)
		}
		if resolved != hash {
			return fmt.Sprintf("finding #%d evidence[%d] hash does not match its ledger record", finding.Seq, i)
		}
		ok, targetOrigin := automatedVerifiedSource(runEntries, src, automatedEvidenceDepth)
		if !ok {
			return fmt.Sprintf("finding #%d evidence[%d] does not resolve to a verified ledger artifact hash or recorded verified tool-output step", finding.Seq, i)
		}
		if !targetOrigin {
			nonTarget++
		}
	}
	if nonTarget == 0 {
		return fmt.Sprintf("finding #%d rests only on target-origin content; cite a host-verified artifact or workspace tool-output step", finding.Seq)
	}
	return ""
}

func automatedVerifiedSource(runEntries []LedgerEntry, e LedgerEntry, depth int) (ok bool, targetOrigin bool) {
	target := automatedTargetOrigin(e.Provenance)
	switch e.Kind {
	case LedgerArtifact:
		return automatedValidHash(e.SHA256), target
	case LedgerStep:
		return e.Result == "ok" && automatedValidHash(e.OutputSHA256), target
	case LedgerEvidence:
		if depth <= 0 || !automatedValidHash(e.SHA256) {
			return false, target
		}
		d, err := decodeAutomatedData(e.Data)
		if err != nil || strings.TrimSpace(d.Ref) == "" {
			return false, target
		}
		src, _, err := resolveAutomatedEvidenceRef(runEntries, d.Ref)
		if err != nil {
			return false, target
		}
		ok, srcTarget := automatedVerifiedSource(runEntries, src, depth-1)
		return ok, target || srcTarget
	}
	return false, target
}

func automatedTargetOrigin(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	return label == "target" || strings.HasPrefix(label, "target:") || strings.HasPrefix(label, "target/")
}

func automatedValidHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// AutomatedDeadEndsDigest renders the run's closed hypotheses and negative
// observations for the final wrap-up record.
func AutomatedDeadEndsDigest(root, runID string) string {
	entries, _, err := ReadLedger(root)
	if err != nil {
		return ""
	}
	runID = automatedRunIDFor(entries, runID)
	if runID == "" {
		return ""
	}
	st := collectAutomatedState(filterAutomatedRun(entries, runID))
	var parts []string
	for _, id := range st.hypOrder {
		d := st.hypStates[id]
		if d.Status == "closed" {
			parts = append(parts, fmt.Sprintf("hypothesis #%d closed: %s (%s)", id, firstNonEmpty(d.Direction, d.Hypothesis), d.CloseReason))
		}
	}
	for _, e := range st.observations {
		d, _ := decodeAutomatedData(e.Data)
		parts = append(parts, fmt.Sprintf("negative host=%s path=%s method=%s actor=%s", d.Host, d.Path, d.Method, d.Actor))
	}
	if len(parts) == 0 {
		return "none recorded"
	}
	return oneLine(strings.Join(parts, "; "), 300)
}
