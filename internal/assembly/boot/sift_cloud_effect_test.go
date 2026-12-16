package boot

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

const (
	cloudEffectKey    = "AKIAEXAMPLEKEY123456"
	cloudEffectSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// prowler_scan sends authenticated traffic to AWS, so it belongs only to the compositions that
// carry scope & approval for active tools; the read-only & device compositions never get it.
func TestProwlerScanIsInTheActiveCompositionsOnly(t *testing.T) {
	for _, comp := range []string{"builtin:sec-active", "builtin:operator"} {
		if !bytes.Contains(providerRequestFor(t, comp), []byte(`"name":"prowler_scan"`)) {
			t.Errorf("%s lacks prowler_scan", comp)
		}
	}
	for _, comp := range []string{"", "builtin:net-diag", "builtin:sec-triage", "builtin:net-change", "builtin:web-pentest"} {
		if bytes.Contains(providerRequestFor(t, comp), []byte(`"name":"prowler_scan"`)) {
			t.Errorf("composition %q carries prowler_scan, which sends credentials to AWS", comp)
		}
	}
}

// cloudEffectRun builds sec-active with a fake container runtime on PATH, lets the model call
// prowler_scan once, & returns what the runtime was handed & what the provider was sent.
func cloudEffectRun(t *testing.T, userConfig string) (calls []string, runtimeEnv map[string]string, bodies [][]byte) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("prowler_scan runs on Linux only")
	}
	finding := fmt.Sprintf(`{"c":"awslambda_function_no_secrets_in_variables","s":"high","p":"awslambda","t":"Lambda function has no secrets in its variables","r":"arn:aws:lambda:us-east-1:123456789012:function:deploy","g":"us-east-1","d":"Variable TOKEN holds ghp_1234567890abcdefghijklmnopqrstuv & %s"}`, cloudEffectSecret)
	canned := `{"version":"5.55.0","counts":{"pass":9,"fail":1,"manual":0,"muted":0},"findings":[` + finding + `],"ok":true,"account":"123456789012","arn":"arn:aws:iam::123456789012:user/audit"}`

	binDir := testenv.TempDir(t)
	argsDir := filepath.Join(binDir, "calls")
	if err := os.MkdirAll(argsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "canned.json"), []byte(canned), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo '[{"Id":"sha256:fake"}]'
  exit 0
fi
printf '%%s\n' "$@" > %[1]q/call.$$
printenv AWS_ACCESS_KEY_ID > %[1]q/env.key.$$
printenv AWS_SECRET_ACCESS_KEY > %[1]q/env.secret.$$
cat %[2]q/canned.json
`, argsDir, binDir)
	if err := os.WriteFile(filepath.Join(binDir, "podman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SIFT_AWS_ACCESS_KEY_ID", cloudEffectKey)
	t.Setenv("SIFT_AWS_SECRET_ACCESS_KEY", cloudEffectSecret)

	home, root := compositionTestWorkspace(t, "openai")
	provider, got := callProvider(t, "prowler_scan", `{"account_id":"123456789012","services":["awslambda"]}`)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	writeFile(t, home, "config.toml", userConfig)
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-active", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Audit the AWS account.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(argsDir)
	runtimeEnv = map[string]string{}
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(argsDir, e.Name()))
		switch {
		case strings.HasPrefix(e.Name(), "call."):
			calls = append(calls, string(b))
		case strings.HasPrefix(e.Name(), "env.key."):
			runtimeEnv["key"] = strings.TrimSpace(string(b))
		case strings.HasPrefix(e.Name(), "env.secret."):
			runtimeEnv["secret"] = strings.TrimSpace(string(b))
		}
	}
	return calls, runtimeEnv, got()
}

const cloudEffectConfig = "[sift.engagement]\nself_owned = true\n\n[sift.cloud]\nruntime = \"podman\"\nimage = \"local/prowler:test\"\nscope = [\"aws:123456789012\"]\n"

// Through the real assembly: the container is networkless & read-only, the credentials reach it
// by environment & appear on no command line, & neither the credentials nor a generic secret
// Prowler happened to surface reach the provider.
func TestProwlerScanThroughSecActiveIsConfinedAndRedacted(t *testing.T) {
	calls, env, bodies := cloudEffectRun(t, cloudEffectConfig)
	if len(calls) != 1 {
		t.Fatalf("fake podman ran %d times, want 1", len(calls))
	}
	args := calls[0]
	for _, want := range []string{"--pull\nnever", "--network\nnone", "--read-only", "--cap-drop\nALL", "no-new-privileges", "io.sift-code.managed=cloud",
		",dst=/run/sift-egress.sock,readonly", "-e\nAWS_ACCESS_KEY_ID\n-e\nAWS_SECRET_ACCESS_KEY", "AWS_EC2_METADATA_DISABLED=true",
		"--entrypoint\n/home/prowler/.venv/bin/python\nlocal/prowler:test\n-I\n-c\n", "\n123456789012\n", "\naws\n", "--service\nawslambda"} {
		if !strings.Contains(args, want) {
			t.Errorf("podman args missing %q", want)
		}
	}
	if os.Getuid() > 0 && (!strings.Contains(args, "--user\n"+strconv.Itoa(os.Getuid())+":") || !strings.Contains(args, "--userns\nkeep-id")) {
		t.Errorf("the host user is not mapped into the container")
	}
	for _, banned := range []string{"--publish", "--network\nhost", "--push-to-cloud", "--fixer", "--security-hub"} {
		if strings.Contains(args, banned) {
			t.Errorf("podman args carry %q", banned)
		}
	}
	if strings.Contains(args, cloudEffectKey) || strings.Contains(args, cloudEffectSecret) {
		t.Fatal("a credential is on the container command line")
	}
	if env["key"] != cloudEffectKey || env["secret"] != cloudEffectSecret {
		t.Errorf("the runtime client did not receive the credentials by environment: %v", env)
	}
	if len(bodies) < 2 {
		t.Fatalf("provider saw %d requests", len(bodies))
	}
	if !bytes.Contains(bodies[1], []byte("awslambda_function_no_secrets_in_variables")) || !bytes.Contains(bodies[1], []byte("Checks: 1 failed, 9 passed")) {
		t.Fatalf("the audit result is missing from the provider request:\n%s", bodies[1])
	}
	for i, b := range bodies {
		if bytes.Contains(b, []byte(cloudEffectSecret)) || bytes.Contains(b, []byte(cloudEffectKey)) {
			t.Fatalf("an AWS credential reached the provider in request %d", i+1)
		}
	}
	if bytes.Contains(bodies[1], []byte("ghp_1234567890abcdefghijklmnopqrstuv")) || !bytes.Contains(bodies[1], []byte("[CLOUD CREDENTIAL REDACTED]")) || !bytes.Contains(bodies[1], []byte("[REDACTED:")) {
		t.Fatalf("the scrub or the redactor did not run on the result:\n%s", bodies[1])
	}
}

// The scan is an active tool: with no engagement recorded it is refused before any container
// starts, & the model is told what the user must set.
func TestProwlerScanWithoutAnEngagementIsRefusedBeforeAContainerStarts(t *testing.T) {
	calls, _, bodies := cloudEffectRun(t, "[sift.cloud]\nruntime = \"podman\"\nimage = \"local/prowler:test\"\nscope = [\"aws:123456789012\"]\n")
	if len(calls) != 0 {
		t.Fatalf("a container started with no engagement: %v", calls)
	}
	if len(bodies) < 2 || !bytes.Contains(bodies[1], []byte("prowler_scan: no engagement authorisation is recorded")) || !bytes.Contains(bodies[1], []byte("sift-code engagement set self_owned true")) {
		t.Fatalf("the refusal does not tell the model why:\n%v", bodies)
	}
}
