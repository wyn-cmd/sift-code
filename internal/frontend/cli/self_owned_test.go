package cli

import (
	"bytes"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

func attest(t *testing.T, input string) (path, root, out string, err error) {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	path, root = config.UserConfigPath(), testenv.TempDir(t)
	var buf bytes.Buffer
	err = attestSelfOwned(path, root, strings.NewReader(input), &buf)
	return path, root, buf.String(), err
}

func TestSelfOwnedAttestationRecordsOnlyAfterANameAndAYes(t *testing.T) {
	path, root, _, err := attest(t, "J. Lim\nyes\n")
	if err != nil {
		t.Fatal(err)
	}
	e := config.LoadForEdit(path).Sift.Engagement
	if !e.SelfOwned || e.AuthorisedBy != "J. Lim" {
		t.Fatalf("recorded %+v", e)
	}
	if engagementSettings(e).CheckAuthorised() != nil {
		t.Fatal("a recorded attestation must satisfy the scan gate")
	}
	if entries, check, lerr := sift.ReadLedger(root); lerr != nil || !check.Intact() || len(entries) != 1 || entries[0].Kind != sift.LedgerNote {
		t.Fatalf("the attestation must be on the ledger: %d entries, %+v, %v", len(entries), check, lerr)
	}
}

func TestSelfOwnedAttestationRefusesBlankOrUnconfirmedAndWritesNothing(t *testing.T) {
	for name, input := range map[string]string{
		"blank name": "\nyes\n",
		"spaces":     "   \nyes\n",
		"no":         "J. Lim\nno\n",
		"maybe":      "J. Lim\nmaybe\n",
		"blank yes":  "J. Lim\n\n",
		"no input":   "",
		"name only":  "J. Lim\n",
	} {
		t.Run(name, func(t *testing.T) {
			path, root, _, err := attest(t, input)
			if err == nil {
				t.Fatal("the attestation was accepted")
			}
			if e := config.LoadForEdit(path).Sift.Engagement; e.SelfOwned || e.AuthorisedBy != "" {
				t.Fatalf("a refused attestation wrote %+v", e)
			}
			if entries, _, _ := sift.ReadLedger(root); len(entries) != 0 {
				t.Fatalf("a refused attestation reached the ledger: %d entries", len(entries))
			}
		})
	}
}

func TestSelfOwnedAttestationIsNotAskedAgainOnceAuthorised(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Engagement.Record(false, "SOW-1", "A. Client", "", "")
	if err := cfg.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := attestSelfOwned(path, testenv.TempDir(t), strings.NewReader(""), &out); err != nil || !strings.Contains(out.String(), "SOW-1") {
		t.Fatalf("err = %v, out = %q", err, out.String())
	}
}
