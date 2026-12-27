package sift

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"reasonix/internal/base/secrets"
	"reasonix/internal/contract/tool"
)

const automatedDataMax = 4096

// AutomatedData is the structured payload stored on automated-mode graph entries.
type AutomatedData struct {
	HypothesisID        int      `json:"hypothesis_id,omitempty"`
	Hypothesis          string   `json:"hypothesis,omitempty"`
	Direction           string   `json:"direction,omitempty"`
	Status              string   `json:"status,omitempty"`
	CloseReason         string   `json:"close_reason,omitempty"`
	NewEvidence         string   `json:"new_evidence,omitempty"`
	ReopenReason        string   `json:"reopen_reason,omitempty"`
	Summary             string   `json:"summary,omitempty"`
	Detail              string   `json:"detail,omitempty"`
	AssetType           string   `json:"asset_type,omitempty"`
	AssetKey            string   `json:"asset_key,omitempty"`
	Evidence            []string `json:"evidence,omitempty"`
	EvidenceHashes      []string `json:"evidence_hashes,omitempty"`
	Ref                 string   `json:"ref,omitempty"`
	Host                string   `json:"host,omitempty"`
	Path                string   `json:"path,omitempty"`
	Method              string   `json:"method,omitempty"`
	Actor               string   `json:"actor,omitempty"`
	StatusCode          int      `json:"status_code,omitempty"`
	Outcome             string   `json:"outcome,omitempty"`
	UntestedDimensions  []string `json:"untested_dimensions,omitempty"`
	Surface             string   `json:"surface,omitempty"`
	RiskArea            string   `json:"risk_area,omitempty"`
	Vector              string   `json:"vector,omitempty"`
	WordlistRun         string   `json:"wordlist_run,omitempty"`
	NestedPaths         string   `json:"nested_paths,omitempty"`
	ParametersTested    string   `json:"parameters_tested,omitempty"`
	MethodMatrix        string   `json:"method_matrix,omitempty"`
	StaticDocsJS        string   `json:"static_docs_js_reviewed,omitempty"`
	ProofBasis          string   `json:"proof_basis,omitempty"`
	Confidence          string   `json:"confidence,omitempty"`
	Verdict             string   `json:"verdict,omitempty"`
	Requests            []string `json:"requests,omitempty"`
	Responses           []string `json:"responses,omitempty"`
	Controls            []string `json:"controls,omitempty"`
	Overview            string   `json:"overview,omitempty"`
	TrustBoundaries     string   `json:"trust_boundaries,omitempty"`
	AttackSurface       string   `json:"attack_surface,omitempty"`
	SeverityCalibration string   `json:"severity_calibration,omitempty"`
	ObjectType          string   `json:"object_type,omitempty"`
	Identifiers         []string `json:"identifiers,omitempty"`
}

// AutomatedWriteArgs is the input accepted by automated_record.
type AutomatedWriteArgs struct {
	ID                  int      `json:"id"`
	Hypothesis          string   `json:"hypothesis"`
	Direction           string   `json:"direction"`
	Status              string   `json:"status"`
	CloseReason         string   `json:"close_reason"`
	NewEvidence         string   `json:"new_evidence"`
	ReopenReason        string   `json:"reopen_reason"`
	Subject             string   `json:"subject"`
	Summary             string   `json:"summary"`
	Detail              string   `json:"detail"`
	AssetType           string   `json:"asset_type"`
	AssetKey            string   `json:"asset_key"`
	Evidence            []string `json:"evidence"`
	Ref                 string   `json:"ref"`
	Host                string   `json:"host"`
	Path                string   `json:"path"`
	Method              string   `json:"method"`
	Actor               string   `json:"actor"`
	StatusCode          int      `json:"status_code"`
	Outcome             string   `json:"outcome"`
	UntestedDimensions  []string `json:"untested_dimensions"`
	Surface             string   `json:"surface"`
	RiskArea            string   `json:"risk_area"`
	Vector              string   `json:"vector"`
	WordlistRun         string   `json:"wordlist_run"`
	NestedPaths         string   `json:"nested_paths"`
	ParametersTested    string   `json:"parameters_tested"`
	MethodMatrix        string   `json:"method_matrix"`
	StaticDocsJS        string   `json:"static_docs_js_reviewed"`
	ProofBasis          string   `json:"proof_basis"`
	Confidence          string   `json:"confidence"`
	Verdict             string   `json:"verdict"`
	Requests            []string `json:"requests"`
	Responses           []string `json:"responses"`
	Controls            []string `json:"controls"`
	Overview            string   `json:"overview"`
	TrustBoundaries     string   `json:"trust_boundaries"`
	AttackSurface       string   `json:"attack_surface"`
	SeverityCalibration string   `json:"severity_calibration"`
	ObjectType          string   `json:"object_type"`
	Identifiers         []string `json:"identifiers"`
}

func decodeAutomatedData(raw string) (AutomatedData, error) {
	var d AutomatedData
	if strings.TrimSpace(raw) == "" {
		return d, errors.New("entry has no structured data")
	}
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return d, fmt.Errorf("invalid structured data: %w", err)
	}
	return d, nil
}

// RecordAutomatedStructured validates & appends one structured run-graph entry.
func RecordAutomatedStructured(root string, call tool.AutomatedCall, kind string, args AutomatedWriteArgs) (int, string, error) {
	if strings.TrimSpace(call.RunID) == "" {
		return 0, "", errors.New("automated_record requires an active acknowledged automated run")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return 0, "", errors.New("kind is required")
	}
	entries, check, err := ReadLedger(root)
	if err != nil {
		return 0, "", err
	}
	if len(entries) > 0 && !check.Intact() {
		return 0, "", fmt.Errorf("ledger chain is broken at entry %d: %s; refusing structured write", check.BrokenAt, check.Problem)
	}
	runEntries := make([]LedgerEntry, 0, len(entries))
	for _, e := range entries {
		if e.RunID == call.RunID {
			runEntries = append(runEntries, e)
		}
	}
	entry := LedgerEntry{
		Kind: kind, Tool: "automated_record", RunID: call.RunID, AckName: call.AckName,
		Model: call.Model, Effort: call.Effort, Result: "recorded",
	}
	var data AutomatedData
	var summary string
	switch kind {
	case LedgerHypothesis:
		data, summary, err = validateHypothesis(runEntries, args)
	case LedgerAsset:
		data, summary, err = validateAsset(args)
	case LedgerFact:
		data, summary, err = validateFact(args)
	case LedgerObservationNegative:
		data, summary, err = validateNegativeObservation(args)
	case LedgerCoverage:
		data, summary, err = validateCoverage(args)
	case LedgerEvidence:
		data, summary, err, entry = validateEvidence(runEntries, args, entry)
	case LedgerFinding:
		data, summary, err = validateFinding(runEntries, args)
	case LedgerAttempt:
		data, summary, err = validateStructuredAttempt(args)
	case LedgerRetest:
		data, summary, err = validateRetest(args)
	case LedgerThreatModel:
		data, summary, err = validateThreatModel(args)
	case LedgerThreatModelAmend:
		data, summary, err = validateThreatModelAmendment(runEntries, args)
	case LedgerTestObject:
		data, summary, err = validateTestObject(args)
	default:
		err = fmt.Errorf("unknown kind %q", kind)
	}
	if err != nil {
		return 0, "", err
	}
	entry.Subject = oneLine(secrets.Redact(firstNonEmpty(args.Subject, summary)), 160)
	entry.Detail = oneLine(secrets.Redact(firstNonEmpty(args.Detail, summary)), ledgerNoteMax)
	raw, err := json.Marshal(data)
	if err != nil {
		return 0, "", fmt.Errorf("marshal structured data: %w", err)
	}
	encoded := oneLine(secrets.Redact(string(raw)), automatedDataMax)
	if len(encoded) > automatedDataMax {
		return 0, "", fmt.Errorf("%s record is too large; keep structured data under %d characters", kind, automatedDataMax)
	}
	entry.Data = encoded
	seq, err := newLedger(root).appendSeq(entry)
	if err != nil {
		return 0, "", err
	}
	return seq, summary, nil
}

func validateHypothesis(runEntries []LedgerEntry, args AutomatedWriteArgs) (AutomatedData, string, error) {
	states, order := hypothesisStates(runEntries)
	status := strings.ToLower(strings.TrimSpace(args.Status))
	if args.ID > 0 {
		return validateHypothesisUpdate(states, args, status)
	}
	return validateNewHypothesis(states, order, args, status)
}

func hypothesisStates(runEntries []LedgerEntry) (map[int]*AutomatedData, []int) {
	states := map[int]*AutomatedData{}
	var order []int
	for _, e := range runEntries {
		if e.Kind != LedgerHypothesis {
			continue
		}
		d, err := decodeAutomatedData(e.Data)
		if err != nil {
			continue
		}
		if d.HypothesisID > 0 {
			if st, ok := states[d.HypothesisID]; ok {
				id := d.HypothesisID
				*st = d
				st.HypothesisID = id
				continue
			}
		}
		copy := d
		states[e.Seq] = &copy
		order = append(order, e.Seq)
	}
	return states, order
}

func validateHypothesisStatus(status string) error {
	if status != "open" && status != "closed" {
		return errors.New("hypothesis status must be open or closed")
	}
	return nil
}

func validateHypothesisUpdate(states map[int]*AutomatedData, args AutomatedWriteArgs, status string) (AutomatedData, string, error) {
	cur, ok := states[args.ID]
	if !ok {
		return AutomatedData{}, "", fmt.Errorf("hypothesis #%d does not exist in this run", args.ID)
	}
	if status == "" {
		status = cur.Status
	}
	if err := validateHypothesisStatus(status); err != nil {
		return AutomatedData{}, "", err
	}
	if cur.Status == "closed" && status == "open" &&
		(strings.TrimSpace(args.NewEvidence) == "" || strings.TrimSpace(args.ReopenReason) == "") {
		return AutomatedData{}, "", fmt.Errorf("hypothesis #%d is closed (%s); reopening requires both new_evidence and reopen_reason", args.ID, cur.CloseReason)
	}
	if status == "closed" && strings.TrimSpace(firstNonEmpty(args.CloseReason, cur.CloseReason)) == "" {
		return AutomatedData{}, "", errors.New("close_reason is required when closing a hypothesis")
	}
	d := *cur
	d.HypothesisID = args.ID
	if strings.TrimSpace(args.Hypothesis) != "" {
		d.Hypothesis = oneLine(args.Hypothesis, ledgerNoteMax)
	}
	if strings.TrimSpace(args.Direction) != "" {
		d.Direction = oneLine(args.Direction, ledgerNoteMax)
	}
	d.Status = status
	applyHypothesisCloseFields(&d, args, status, cur.CloseReason)
	return d, fmt.Sprintf("hypothesis #%d %s: %s", args.ID, status, d.Hypothesis), nil
}

func applyHypothesisCloseFields(d *AutomatedData, args AutomatedWriteArgs, status, priorReason string) {
	if status == "closed" {
		d.CloseReason = oneLine(firstNonEmpty(args.CloseReason, priorReason), ledgerNoteMax)
		return
	}
	d.CloseReason = ""
	if strings.TrimSpace(args.NewEvidence) != "" {
		d.NewEvidence = oneLine(args.NewEvidence, ledgerNoteMax)
	}
	if strings.TrimSpace(args.ReopenReason) != "" {
		d.ReopenReason = oneLine(args.ReopenReason, ledgerNoteMax)
	}
}

func validateNewHypothesis(states map[int]*AutomatedData, order []int, args AutomatedWriteArgs, status string) (AutomatedData, string, error) {
	hyp, dir := strings.TrimSpace(args.Hypothesis), strings.TrimSpace(args.Direction)
	if hyp == "" && dir == "" {
		return AutomatedData{}, "", errors.New("hypothesis or direction is required when creating a hypothesis")
	}
	if status == "" {
		status = "open"
	}
	if err := validateHypothesisStatus(status); err != nil {
		return AutomatedData{}, "", err
	}
	if status == "closed" && strings.TrimSpace(args.CloseReason) == "" {
		return AutomatedData{}, "", errors.New("close_reason is required when closing a hypothesis")
	}
	if err := checkDuplicateHypothesis(states, order, firstNonEmpty(dir, hyp)); err != nil {
		return AutomatedData{}, "", err
	}
	d := AutomatedData{
		Hypothesis: oneLine(hyp, ledgerNoteMax), Direction: oneLine(dir, ledgerNoteMax),
		Status: status, CloseReason: oneLine(args.CloseReason, ledgerNoteMax),
	}
	if d.Hypothesis == "" {
		d.Hypothesis = d.Direction
	}
	return d, fmt.Sprintf("hypothesis %s: %s", status, d.Hypothesis), nil
}

func checkDuplicateHypothesis(states map[int]*AutomatedData, order []int, direction string) error {
	norm := normalizeAutomatedDirection(direction)
	if norm == "" {
		return nil
	}
	for _, id := range order {
		st := states[id]
		if st == nil {
			continue
		}
		stDir := normalizeAutomatedDirection(firstNonEmpty(st.Direction, st.Hypothesis))
		if stDir == "" || norm != stDir {
			continue
		}
		if st.Status == "closed" {
			return fmt.Errorf("hypothesis #%d is already closed for this direction (%s); supply id with both new_evidence and reopen_reason to reopen", id, st.CloseReason)
		}
		return fmt.Errorf("hypothesis #%d is already open for this direction; update #%d instead of duplicating it", id, id)
	}
	return nil
}

func validateAsset(args AutomatedWriteArgs) (AutomatedData, string, error) {
	key := strings.TrimSpace(firstNonEmpty(args.AssetKey, args.Subject))
	if key == "" {
		return AutomatedData{}, "", errors.New("asset_key or subject is required for an asset record")
	}
	d := AutomatedData{AssetType: strings.TrimSpace(args.AssetType), AssetKey: oneLine(key, 160), Summary: oneLine(args.Summary, ledgerNoteMax)}
	return d, "asset " + d.AssetKey, nil
}

func validateFact(args AutomatedWriteArgs) (AutomatedData, string, error) {
	summary := strings.TrimSpace(firstNonEmpty(args.Summary, args.Detail))
	if summary == "" {
		return AutomatedData{}, "", errors.New("summary is required for a fact record")
	}
	d := AutomatedData{Summary: oneLine(summary, ledgerNoteMax), Detail: oneLine(args.Detail, ledgerNoteMax),
		Confidence: strings.ToLower(strings.TrimSpace(args.Confidence)), Outcome: strings.ToLower(strings.TrimSpace(args.Outcome))}
	return d, "fact: " + oneLine(summary, 120), nil
}

func validateNegativeObservation(args AutomatedWriteArgs) (AutomatedData, string, error) {
	host := strings.TrimSpace(args.Host)
	path, method, actor := strings.TrimSpace(args.Path), strings.ToUpper(strings.TrimSpace(args.Method)), strings.TrimSpace(args.Actor)
	if host == "" {
		return AutomatedData{}, "", errors.New("host is required for an observation_negative record")
	}
	if path == "" && method == "" && actor == "" {
		return AutomatedData{}, "", errors.New("a negative observation needs at least one scope dimension: path, method, or actor")
	}
	outcome := strings.ToLower(strings.TrimSpace(args.Outcome))
	if outcome == "" {
		outcome = "negative"
	}
	switch outcome {
	case "negative", "blocked", "incomplete", "verified":
	default:
		return AutomatedData{}, "", errors.New("outcome must be negative, blocked, incomplete, or verified")
	}
	untested := cleanStrings(args.UntestedDimensions, 32, 120)
	d := AutomatedData{
		Host: oneLine(host, 160), Path: oneLine(path, 240), Method: method, Actor: oneLine(actor, 120),
		StatusCode: args.StatusCode, Outcome: outcome, UntestedDimensions: untested,
		Summary: oneLine(args.Summary, ledgerNoteMax), Detail: oneLine(args.Detail, ledgerNoteMax),
	}
	scope := host
	if path != "" {
		scope += " " + path
	}
	if method != "" {
		scope = method + " " + scope
	}
	return d, "observation_negative: " + oneLine(scope, 120), nil
}

func validateCoverage(args AutomatedWriteArgs) (AutomatedData, string, error) {
	surface := strings.TrimSpace(args.Surface)
	if surface == "" {
		return AutomatedData{}, "", errors.New("surface is required for a coverage record")
	}
	missing := make([]string, 0, 5)
	for name, val := range map[string]string{
		"wordlist_run": args.WordlistRun, "nested_paths": args.NestedPaths,
		"parameters_tested": args.ParametersTested, "method_matrix": args.MethodMatrix,
		"static_docs_js_reviewed": args.StaticDocsJS,
	} {
		if strings.TrimSpace(val) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return AutomatedData{}, "", fmt.Errorf("coverage record requires all five discovery_artifact fields; missing: %s", strings.Join(sortedStrings(missing), ", "))
	}
	d := AutomatedData{
		Surface: oneLine(surface, 200), RiskArea: oneLine(args.RiskArea, 160), Vector: oneLine(args.Vector, 160),
		WordlistRun: oneLine(args.WordlistRun, 240), NestedPaths: oneLine(args.NestedPaths, 240),
		ParametersTested: oneLine(args.ParametersTested, 240), MethodMatrix: oneLine(args.MethodMatrix, 240),
		StaticDocsJS: oneLine(args.StaticDocsJS, 240), Summary: oneLine(args.Summary, ledgerNoteMax),
		Detail: oneLine(args.Detail, ledgerNoteMax),
	}
	return d, "coverage: " + d.Surface, nil
}

func validateEvidence(runEntries []LedgerEntry, args AutomatedWriteArgs, entry LedgerEntry) (AutomatedData, string, error, LedgerEntry) {
	ref := strings.TrimSpace(args.Ref)
	if ref == "" {
		return AutomatedData{}, "", errors.New("ref is required for an evidence record (a ledger #seq, hash, or artifact path)"), entry
	}
	src, hash, err := resolveAutomatedEvidenceRef(runEntries, ref)
	if err != nil {
		return AutomatedData{}, "", err, entry
	}
	d := AutomatedData{
		Ref: ref, Summary: oneLine(firstNonEmpty(args.Summary, args.Subject), ledgerNoteMax),
		Detail: oneLine(args.Detail, ledgerNoteMax), Confidence: strings.ToLower(strings.TrimSpace(args.Confidence)),
	}
	entry.SHA256 = hash
	entry.Provenance = src.Provenance
	if src.Artifact != "" {
		entry.Artifact = src.Artifact
	}
	if d.Summary == "" {
		d.Summary = "evidence from " + firstNonEmpty(src.Tool, "ledger") + " #" + strconv.Itoa(src.Seq)
	}
	return d, fmt.Sprintf("evidence %s sha256=%s", ref, hash), nil, entry
}

func validateFinding(runEntries []LedgerEntry, args AutomatedWriteArgs) (AutomatedData, string, error) {
	summary := strings.TrimSpace(firstNonEmpty(args.Summary, args.Subject, args.Detail))
	if summary == "" {
		return AutomatedData{}, "", errors.New("summary is required for a finding record")
	}
	if len(args.Evidence) == 0 {
		return AutomatedData{}, "", errors.New("a finding requires at least one evidence reference")
	}
	proof := strings.ToLower(strings.TrimSpace(args.ProofBasis))
	switch proof {
	case "", "executed-live", "executed-lab", "static-analysis-unexecuted":
	default:
		return AutomatedData{}, "", errors.New("proof_basis must be executed-live, executed-lab, or static-analysis-unexecuted")
	}
	confidence := strings.ToLower(strings.TrimSpace(args.Confidence))
	switch confidence {
	case "", "high", "medium", "low":
	default:
		return AutomatedData{}, "", errors.New("confidence must be high, medium, or low")
	}
	refs := make([]string, 0, len(args.Evidence))
	hashes := make([]string, 0, len(args.Evidence))
	for i, raw := range args.Evidence {
		ref := strings.TrimSpace(raw)
		if ref == "" {
			return AutomatedData{}, "", fmt.Errorf("finding evidence[%d] is empty", i)
		}
		_, hash, err := resolveAutomatedEvidenceRef(runEntries, ref)
		if err != nil {
			return AutomatedData{}, "", fmt.Errorf("finding evidence[%d]: %w", i, err)
		}
		refs = append(refs, ref)
		hashes = append(hashes, hash)
	}
	d := AutomatedData{
		Summary: oneLine(summary, ledgerNoteMax), Detail: oneLine(args.Detail, ledgerNoteMax),
		Evidence: refs, EvidenceHashes: hashes, ProofBasis: proof, Confidence: confidence,
	}
	return d, "finding: " + oneLine(summary, 120), nil
}

func validateRetest(args AutomatedWriteArgs) (AutomatedData, string, error) {
	verdict := strings.ToLower(strings.TrimSpace(args.Verdict))
	switch verdict {
	case "reproduced", "fixed", "inconclusive":
	default:
		return AutomatedData{}, "", errors.New("retest verdict must be reproduced, fixed, or inconclusive")
	}
	requests := cleanStrings(args.Requests, 8, 240)
	responses := cleanStrings(args.Responses, 8, 240)
	controls := cleanStrings(args.Controls, 8, 240)
	if len(requests) == 0 {
		return AutomatedData{}, "", errors.New("retest requires at least one request citation")
	}
	if len(responses) == 0 {
		return AutomatedData{}, "", errors.New("retest requires at least one response citation")
	}
	if len(controls) == 0 {
		return AutomatedData{}, "", errors.New("retest requires a negative control citation before accepting reproduced, fixed, or inconclusive")
	}
	d := AutomatedData{
		Verdict: verdict, Requests: requests, Responses: responses, Controls: controls,
		Summary: oneLine(firstNonEmpty(args.Summary, args.Subject), ledgerNoteMax),
		Detail:  oneLine(args.Detail, ledgerNoteMax), Ref: oneLine(args.Ref, 160),
	}
	return d, "retest " + verdict + ": " + oneLine(firstNonEmpty(d.Summary, d.Ref, "finding"), 120), nil
}

func validateThreatModel(args AutomatedWriteArgs) (AutomatedData, string, error) {
	sections := map[string]string{
		"overview": args.Overview, "trust_boundaries": args.TrustBoundaries,
		"attack_surface": args.AttackSurface, "severity_calibration": args.SeverityCalibration,
	}
	missing := make([]string, 0, len(sections))
	for name, val := range sections {
		if strings.TrimSpace(val) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return AutomatedData{}, "", fmt.Errorf("threat_model requires overview, trust_boundaries, attack_surface, and severity_calibration; missing: %s", strings.Join(sortedStrings(missing), ", "))
	}
	d := AutomatedData{
		Summary:  oneLine(firstNonEmpty(args.Summary, args.Subject, "shared threat model"), 200),
		Overview: oneLine(args.Overview, 900), TrustBoundaries: oneLine(args.TrustBoundaries, 900),
		AttackSurface: oneLine(args.AttackSurface, 900), SeverityCalibration: oneLine(args.SeverityCalibration, 900),
	}
	return d, "threat_model: " + d.Summary, nil
}

func validateThreatModelAmendment(runEntries []LedgerEntry, args AutomatedWriteArgs) (AutomatedData, string, error) {
	detail := strings.TrimSpace(firstNonEmpty(args.Detail, args.Summary))
	if detail == "" {
		return AutomatedData{}, "", errors.New("threat_model_amendment requires detail")
	}
	hasModel := false
	for _, e := range runEntries {
		if e.Kind == LedgerThreatModel {
			hasModel = true
			break
		}
	}
	if !hasModel {
		return AutomatedData{}, "", errors.New("threat_model_amendment requires a threat_model record in this run first")
	}
	d := AutomatedData{
		Summary: oneLine(firstNonEmpty(args.Summary, args.Subject, "amendment"), 200),
		Detail:  oneLine(detail, ledgerNoteMax),
	}
	return d, "threat_model amendment: " + d.Summary, nil
}

func validateTestObject(args AutomatedWriteArgs) (AutomatedData, string, error) {
	identifiers := cleanStrings(args.Identifiers, 20, 200)
	if len(identifiers) == 0 {
		return AutomatedData{}, "", errors.New("test_object requires at least one identifier issued by the target (id, email, filename, or numbered name)")
	}
	for i, id := range identifiers {
		if len(id) < 3 {
			return AutomatedData{}, "", fmt.Errorf("test_object identifier[%d] is shorter than 3 characters", i)
		}
		if !strings.ContainsAny(id, "0123456789@") {
			return AutomatedData{}, "", fmt.Errorf("test_object identifier[%d] %q looks like a table, route, or role word; register only target-issued identifiers (ids, emails, numbered names)", i, id)
		}
	}
	status := strings.ToLower(strings.TrimSpace(args.Status))
	if status == "" {
		status = "created"
	}
	if status != "created" && status != "cleaned" {
		return AutomatedData{}, "", errors.New("test_object status must be created or cleaned")
	}
	objType := strings.ToLower(strings.TrimSpace(firstNonEmpty(args.ObjectType, "object")))
	d := AutomatedData{
		Identifiers: identifiers, ObjectType: oneLine(objType, 80), Status: status,
		Summary: oneLine(firstNonEmpty(args.Summary, args.Subject), ledgerNoteMax),
		Detail:  oneLine(args.Detail, ledgerNoteMax),
	}
	if d.Summary == "" {
		d.Summary = strings.Join(identifiers, ", ")
	}
	return d, "test_object " + status + " (" + d.ObjectType + "): " + oneLine(d.Summary, 100), nil
}

func validateStructuredAttempt(args AutomatedWriteArgs) (AutomatedData, string, error) {
	summary := strings.TrimSpace(firstNonEmpty(args.Summary, args.Detail, args.Hypothesis, args.Direction))
	if summary == "" {
		return AutomatedData{}, "", errors.New("summary, detail, hypothesis, or direction is required for an attempt record")
	}
	d := AutomatedData{
		HypothesisID: args.ID, Hypothesis: oneLine(args.Hypothesis, ledgerNoteMax), Direction: oneLine(args.Direction, ledgerNoteMax),
		Summary: oneLine(summary, ledgerNoteMax), Detail: oneLine(args.Detail, ledgerNoteMax),
		Outcome: strings.ToLower(strings.TrimSpace(args.Outcome)), Confidence: strings.ToLower(strings.TrimSpace(args.Confidence)),
	}
	return d, "attempt: " + oneLine(summary, 120), nil
}

func resolveAutomatedEvidenceRef(runEntries []LedgerEntry, ref string) (LedgerEntry, string, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "#"))
	if n, err := strconv.Atoi(trimmed); err == nil {
		for _, e := range runEntries {
			if e.Seq != n {
				continue
			}
			hash := automatedEntryHash(e)
			if hash == "" {
				return e, "", fmt.Errorf("ledger entry #%d has no recorded output or artifact hash", n)
			}
			return e, hash, nil
		}
		return LedgerEntry{}, "", fmt.Errorf("ledger entry #%d is not part of this run", n)
	}
	for _, e := range runEntries {
		if e.SHA256 == trimmed || e.OutputSHA256 == trimmed || e.Artifact == trimmed {
			hash := automatedEntryHash(e)
			if hash != "" {
				return e, hash, nil
			}
		}
	}
	return LedgerEntry{}, "", fmt.Errorf("evidence reference %q does not resolve to a hashed entry in this run", ref)
}

func automatedEntryHash(e LedgerEntry) string {
	if e.SHA256 != "" {
		return e.SHA256
	}
	return e.OutputSHA256
}

func normalizeAutomatedDirection(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

func cleanStrings(vals []string, maxCount, maxLen int) []string {
	out := make([]string, 0, min(len(vals), maxCount))
	for _, v := range vals {
		v = oneLine(v, maxLen)
		if v != "" {
			out = append(out, v)
		}
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func sortedStrings(vals []string) []string {
	out := append([]string(nil), vals...)
	if len(out) < 2 {
		return out
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
