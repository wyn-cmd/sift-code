package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func iamRun(t *testing.T, files map[string]string, args string) (string, error) {
	t.Helper()
	root := testenv.TempDir(t)
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return newIAMPolicyCheckTool(root).Execute(context.Background(), json.RawMessage(args))
}

func TestIAMPolicyCheckFlagsBroadGrantsAndLeavesScopedOnesAlone(t *testing.T) {
	out, err := iamRun(t, map[string]string{
		"admin.json":  `{"Version":"2012-10-17","Statement":[{"Sid":"All","Effect":"Allow","Action":"*","Resource":"*"}]}`,
		"pass.json":   `{"Statement":{"Effect":"Allow","Action":["iam:PassRole","s3:*","iam:CreatePolicyVersion"],"Resource":"*"}}`,
		"notact.json": `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","NotResource":"arn:aws:s3:::keep"}]}`,
		"safe.json":   `{"Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b/*"},{"Effect":"Deny","Action":"*","Resource":"*"}]}`,
	}, `{"path":"."}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"4 policy documents", "[CRITICAL] admin-access admin.json statement 0 (All)", "passrole-any pass.json", "service-wildcard pass.json", "privilege-escalation pass.json", "not-action-allow notact.json", "not-resource-allow notact.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "safe.json") {
		t.Errorf("a scoped allow & a deny must not be flagged:\n%s", out)
	}
}

func TestIAMPolicyCheckReadsWrappersTrustPoliciesAndPublicPrincipals(t *testing.T) {
	out, err := iamRun(t, map[string]string{
		"role.json":   `{"RoleName":"r","AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}}`,
		"bucket.json": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::c/*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}}]}`,
		"list.json":   `[{"PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}},{"PolicyDocument":{"Statement":[]}}]`,
		"other.json":  `{"name":"not a policy"}`,
	}, `{"path":"."}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"public-trust role.json", "public-principal bucket.json statement 0", "iam-wildcard list.json[0]", "1 .json files held no policy document: other.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "bucket.json statement 1") {
		t.Errorf("a public principal with a Condition must not be flagged:\n%s", out)
	}
}

func TestIAMPolicyCheckConfinesPathsAndNeedsOne(t *testing.T) {
	if _, err := iamRun(t, map[string]string{"a.json": "{}"}, `{"path":"../x"}`); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("err = %v", err)
	}
	if _, err := iamRun(t, map[string]string{"a.json": "{}"}, `{}`); err == nil {
		t.Error("a missing path must be refused")
	}
	if _, err := iamRun(t, map[string]string{"a.txt": "x"}, `{"path":"."}`); err == nil {
		t.Error("a folder with no .json must be refused")
	}
}
