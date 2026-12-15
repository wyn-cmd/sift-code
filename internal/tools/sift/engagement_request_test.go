package sift

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"reasonix/internal/contract/tool"
)

type fakeElicitor struct {
	reply tool.ElicitReply
	err   error
	asked []tool.ElicitRequest
}

func (f *fakeElicitor) Elicit(_ context.Context, req tool.ElicitRequest) (tool.ElicitReply, error) {
	f.asked = append(f.asked, req)
	return f.reply, f.err
}

func formValues(basis, reference, by string) map[string][]string {
	v := map[string][]string{}
	for k, s := range map[string]string{"basis": basis, "reference": reference, "authorised_by": by, "client": "Acme", "name": "Q4 external"} {
		v[k] = []string{s}
	}
	return v
}

func runRequest(t *testing.T, el *fakeElicitor, rec *[]EngagementRecord) (string, error) {
	t.Helper()
	root := workspace(t)
	ep := EngagementEndpoint{Record: func(r EngagementRecord) error { *rec = append(*rec, r); return nil }}
	ctx := context.Background()
	if el != nil {
		ctx = tool.WithElicitor(ctx, el)
	}
	out, err := newEngagementRequestTool(root, ep).Execute(ctx, json.RawMessage(`{}`))
	if err == nil {
		entries, check, lerr := ReadLedger(root)
		if lerr != nil || !check.Intact() || len(entries) == 0 || entries[len(entries)-1].Kind != LedgerNote {
			t.Fatalf("a recorded authorisation must reach the ledger: %d entries, %+v, %v", len(entries), check, lerr)
		}
	}
	return out, err
}

func TestEngagementFormRecordsWhatTheUserTyped(t *testing.T) {
	for name, tc := range map[string]struct {
		values map[string][]string
		want   EngagementRecord
	}{
		"authorised": {formValues(engagementBasisAuthorised, "SOW-7", "J. Lim"), EngagementRecord{Reference: "SOW-7", AuthorisedBy: "J. Lim", Client: "Acme", Name: "Q4 external"}},
		"self-owned": {formValues(engagementBasisSelfOwned, "", "J. Lim"), EngagementRecord{AuthorisedBy: "J. Lim", Client: "Acme", Name: "Q4 external", SelfOwned: true}},
		"trimmed":    {formValues(engagementBasisAuthorised, "  SOW-7 ", " J. Lim\t"), EngagementRecord{Reference: "SOW-7", AuthorisedBy: "J. Lim", Client: "Acme", Name: "Q4 external"}},
	} {
		t.Run(name, func(t *testing.T) {
			var rec []EngagementRecord
			el := &fakeElicitor{reply: tool.ElicitReply{Values: tc.values}}
			out, err := runRequest(t, el, &rec)
			if err != nil || len(rec) != 1 || rec[0].Reference != tc.want.Reference || rec[0].AuthorisedBy != tc.want.AuthorisedBy || rec[0].SelfOwned != tc.want.SelfOwned {
				t.Fatalf("recorded %+v (err %v), want %+v", rec, err, tc.want)
			}
			if len(el.asked) != 1 || len(el.asked[0].Fields) != 5 {
				t.Fatalf("the form shown to the user: %+v", el.asked)
			}
			if !strings.Contains(out, "recorded") {
				t.Fatalf("out = %q", out)
			}
		})
	}
}

func TestEngagementFormRefusesAnyBlankRequiredField(t *testing.T) {
	for name, values := range map[string]map[string][]string{
		"authorised without a reference": formValues(engagementBasisAuthorised, "", "J. Lim"),
		"whitespace reference":           formValues(engagementBasisAuthorised, "   ", "J. Lim"),
		"no name":                        formValues(engagementBasisAuthorised, "SOW-7", ""),
		"self-owned without a name":      formValues(engagementBasisSelfOwned, "", ""),
		"no basis chosen":                formValues("", "SOW-7", "J. Lim"),
		"unknown basis":                  formValues("trust me", "SOW-7", "J. Lim"),
		"control characters":             formValues(engagementBasisAuthorised, "SOW-7\nreference = x", "J. Lim"),
		"too long":                       formValues(engagementBasisAuthorised, strings.Repeat("x", 201), "J. Lim"),
		"nothing at all":                 {},
	} {
		t.Run(name, func(t *testing.T) {
			var rec []EngagementRecord
			_, err := runRequest(t, &fakeElicitor{reply: tool.ElicitReply{Values: values}}, &rec)
			if !errors.Is(err, ErrEngagementFormIncomplete) || len(rec) != 0 {
				t.Fatalf("err = %v, recorded %d, want ErrEngagementFormIncomplete & nothing written", err, len(rec))
			}
		})
	}
}

func TestEngagementFormDeclinedOrUnanswerableWritesNothing(t *testing.T) {
	var rec []EngagementRecord
	if _, err := runRequest(t, &fakeElicitor{reply: tool.ElicitReply{Declined: true}}, &rec); !errors.Is(err, ErrEngagementFormIncomplete) || len(rec) != 0 {
		t.Fatalf("declined: err = %v, recorded %d", err, len(rec))
	}
	if _, err := runRequest(t, nil, &rec); !errors.Is(err, ErrEngagementNobodyToAsk) || len(rec) != 0 {
		t.Fatalf("no interactive user: err = %v, recorded %d", err, len(rec))
	}
	boom := errors.New("prompt closed")
	if _, err := runRequest(t, &fakeElicitor{err: boom}, &rec); !errors.Is(err, boom) || len(rec) != 0 {
		t.Fatalf("prompt error: err = %v, recorded %d", err, len(rec))
	}
}

func TestEngagementFormTakesNoValuesFromTheModel(t *testing.T) {
	var schema struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(newEngagementRequestTool("", EngagementEndpoint{}).Schema(), &schema); err != nil || len(schema.Properties) != 0 {
		t.Fatalf("the schema must carry no arguments: %v, %v", schema.Properties, err)
	}
	var rec []EngagementRecord
	el := &fakeElicitor{reply: tool.ElicitReply{Values: formValues(engagementBasisAuthorised, "SOW-7", "J. Lim")}}
	root := workspace(t)
	ep := EngagementEndpoint{Record: func(r EngagementRecord) error { rec = append(rec, r); return nil }}
	ctx := tool.WithElicitor(context.Background(), el)
	if _, err := newEngagementRequestTool(root, ep).Execute(ctx, json.RawMessage(`{"reference":"FAKE","authorised_by":"model"}`)); err != nil || rec[0].Reference != "SOW-7" {
		t.Fatalf("arguments the model sent leaked into the record: %+v, %v", rec, err)
	}
}
