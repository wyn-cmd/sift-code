package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"reasonix/internal/contract/tool"
)

var (
	// ErrEngagementNobodyToAsk: no interactive user is attached, so nobody can fill in the engagement form.
	ErrEngagementNobodyToAsk = errors.New("no person is attached to fill in the engagement form")
	// ErrEngagementFormIncomplete: the user declined the form, or left a required field blank.
	ErrEngagementFormIncomplete = errors.New("the engagement form was not completed")
)

const (
	engagementBasisAuthorised = "Authorised by a client or manager"
	engagementBasisSelfOwned  = "Self-owned: these are my own systems"
	engagementFieldMax        = 200
)

// EngagementRecord is what the user typed into the engagement form.
type EngagementRecord struct {
	Reference, AuthorisedBy, Client, Name string
	SelfOwned                             bool
}

type engagementRequestTool struct {
	root string
	ep   EngagementEndpoint
}

func newEngagementRequestTool(root string, ep EngagementEndpoint) *engagementRequestTool {
	return &engagementRequestTool{root: root, ep: ep}
}

func (*engagementRequestTool) Name() string { return "engagement_request" }
func (*engagementRequestTool) Description() string {
	return "Ask the user to record who authorised this test, when an active tool refuses with \"no engagement authorisation is recorded\". Takes no arguments: the host shows the user a form (the basis, a reference such as a ticket or contract number, the name of who authorised the test, optionally the client & engagement name) and only the user can fill it in. A blank required field refuses the form & nothing is recorded. You cannot supply or guess the values, & no approval mode answers for the user."
}
func (*engagementRequestTool) ReadOnly() bool { return false }
func (*engagementRequestTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

func (t *engagementRequestTool) Execute(ctx context.Context, _ json.RawMessage) (string, error) {
	el, ok := tool.ElicitorFrom(ctx)
	if !ok {
		return "", fmt.Errorf("engagement_request: %w: the user can run sift-code engagement set reference <ticket>, sift-code engagement set authorised_by <name>, or sift-code engagement set self_owned true for systems they own", ErrEngagementNobodyToAsk)
	}
	if t.ep.Record == nil {
		return "", errors.New("engagement_request: this host cannot record an engagement")
	}
	cur := t.ep.get()
	reply, err := el.Elicit(ctx, tool.ElicitRequest{
		Source:  "sift-code engagement authorisation",
		Message: "Active scans need a recorded authorisation. This is written to your user config & the engagement ledger, & printed in reports. Leave nothing required blank.",
		Fields: []tool.ElicitField{
			{Name: "basis", Title: "Basis of authorisation", Description: "Who stands behind this test?",
				Choices: []string{engagementBasisAuthorised, engagementBasisSelfOwned}},
			{Name: "reference", Title: "Reference", Description: "Ticket, statement of work or contract number. Required unless self-owned.", Default: nonEmpty(cur.Reference)},
			{Name: "authorised_by", Title: "Authorised by", Description: "Name of the person or role who authorised the test (yourself, if self-owned). Required.", Default: nonEmpty(cur.AuthorisedBy)},
			{Name: "client", Title: "Client (optional)", Default: nonEmpty(cur.Client)},
			{Name: "name", Title: "Engagement name (optional)", Default: nonEmpty(cur.Name)},
		},
	})
	if err != nil {
		return "", fmt.Errorf("engagement_request: %w", err)
	}
	if reply.Declined {
		return "", fmt.Errorf("engagement_request: %w: the user declined", ErrEngagementFormIncomplete)
	}
	rec, err := engagementRecordFrom(reply.Values)
	if err != nil {
		return "", fmt.Errorf("engagement_request: %w", err)
	}
	if err := t.ep.Record(rec); err != nil {
		return "", fmt.Errorf("engagement_request: could not save the record: %w", err)
	}
	authority := EngagementSettings{Reference: rec.Reference, AuthorisedBy: rec.AuthorisedBy, SelfOwned: rec.SelfOwned}.Authority()
	if err := AppendLedgerNote(t.root, "engagement authorisation entered by the user at the prompt: "+authority); err != nil {
		return "", fmt.Errorf("engagement_request: the record is saved but the ledger cannot be written, so scans stay refused: %w", err)
	}
	return "Engagement authorisation recorded (" + authority + "). Active scans of in-scope targets are now permitted; a target outside scope is still put to the user.", nil
}

func engagementRecordFrom(values map[string][]string) (EngagementRecord, error) {
	get := func(name string) (string, error) {
		var v string
		if vs := values[name]; len(vs) > 0 {
			v = strings.TrimSpace(vs[0])
		}
		if utf8.RuneCountInString(v) > engagementFieldMax || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return "", fmt.Errorf("%w: %s is too long or contains control characters", ErrEngagementFormIncomplete, name)
		}
		return v, nil
	}
	var rec EngagementRecord
	basis, err := get("basis")
	if err != nil {
		return rec, err
	}
	for name, dst := range map[string]*string{"reference": &rec.Reference, "authorised_by": &rec.AuthorisedBy, "client": &rec.Client, "name": &rec.Name} {
		if *dst, err = get(name); err != nil {
			return rec, err
		}
	}
	var blank []string
	switch basis {
	case engagementBasisAuthorised:
		if rec.Reference == "" {
			blank = append(blank, "reference")
		}
	case engagementBasisSelfOwned:
		rec.SelfOwned = true
	default:
		blank = append(blank, "basis")
	}
	if rec.AuthorisedBy == "" {
		blank = append(blank, "authorised_by")
	}
	if len(blank) > 0 {
		return EngagementRecord{}, fmt.Errorf("%w: %s left blank", ErrEngagementFormIncomplete, strings.Join(blank, " & "))
	}
	return rec, nil
}
