//go:build realbin

package sift

// prowler_scan needs real AWS credentials, which these tests never use: they run the real
// Prowler image against a mock account & against AWS's sign-in service with fake keys.
// They run with SIFT_REALBIN_CONTAINERS=1.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/safety/egress"
)

const cloudMotoImage = "docker.io/motoserver/moto:latest"

func cloudRealHost(t *testing.T) (*cloudHost, CloudEndpoint, string) {
	t.Helper()
	needContainers(t)
	h := newCloudHost(CloudEndpoint{})
	ep, bin, err := h.ready(context.Background())
	if errors.Is(err, ErrCloudImageMissing) {
		t.Skipf("run sift-code cloud pull first (%v)", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return h, ep, bin
}

func TestRealCloudPullAcceptsThePinnedIndexDigest(t *testing.T) {
	needContainers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	image, err := PullCloud(ctx, CloudEndpoint{}, os.Stderr, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	st := ProbeCloud(ctx, CloudEndpoint{})
	if st.Err != nil || !st.ImagePresent || st.Image != image || !strings.Contains(image, "@sha256:") {
		t.Fatalf("after pull: %+v (image %q)", st, image)
	}
}

// The whole container script, under the production flags except for the network: moto stands in
// for AWS inside one pod, because Prowler honours AWS_ENDPOINT_URL. Read-only root, noexec /tmp,
// dropped capabilities & the host-user mapping all stay on.
func TestRealCloudAuditsAMockAccountUnderTheProductionHardening(t *testing.T) {
	h, ep, bin := cloudRealHost(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	pod := "sift-realbin-cloud-" + hex.EncodeToString(rnd[:])
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	run := func(args ...string) string {
		out, err := h.inspect(ctx, bin, args...)
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", bin, args, err, out)
		}
		return out
	}
	run("pod", "create", "--name", pod, "--userns", "keep-id")
	t.Cleanup(func() { _, _ = h.inspect(context.Background(), bin, "pod", "rm", "-f", pod) })
	run("run", "-d", "--pod", pod, "--name", pod+"-moto", cloudMotoImage)
	time.Sleep(4 * time.Second)
	seed := `
import boto3, json
kw = dict(endpoint_url="http://127.0.0.1:5000", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing")
boto3.client("s3", **kw).create_bucket(Bucket="sift-demo-public-bucket")
iam = boto3.client("iam", **kw)
iam.create_user(UserName="demo-admin")
iam.create_login_profile(UserName="demo-admin", Password="Xx1!demoDemoDemo")
p = iam.create_policy(PolicyName="demo-star", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
iam.attach_user_policy(UserName="demo-admin", PolicyArn=p["Policy"]["Arn"])
`
	run("run", "--rm", "--pod", pod, "--user", uid+":"+gid, "--entrypoint", "/home/prowler/.venv/bin/python", ep.Image, "-c", seed)

	px, err := egress.Start(egress.Policy{Allow: cloudAllowedHosts}, egress.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	if err := px.ListenUnix(filepath.Join(testenv.TempDir(t), "egress.sock")); err != nil {
		t.Fatal(err)
	}
	audit := func(expected string) (scannerResult, error) {
		script := []string{expected, egress.NewToken(), "2000", "aws", "-b", "--no-color", "--log-level", "ERROR", "--output-formats", "json-ocsf",
			"--output-directory", "/tmp/out", "--output-filename", "scan", "--ignore-exit-code-3", "--region", "us-east-1", "--service", "iam", "s3"}
		args := h.runArgs(ep, pod+"-prowler", px.SocketPath(), false, script)
		// The pod owns the network & the user namespace; everything else is the production invocation.
		i := slices.Index(args, "--network")
		args = slices.Replace(args, i, i+2, "--pod", pod, "--user", uid+":"+gid, "-e", "AWS_ENDPOINT_URL=http://127.0.0.1:5000")
		env := []string{"AWS_ACCESS_KEY_ID=testing", "AWS_SECRET_ACCESS_KEY=testing"}
		return runContainerEnv(ctx, bin, args, env, 10*time.Minute, ErrCloudTimeout)
	}

	res, err := audit(cloudAcct)
	if err != nil {
		t.Fatal(err)
	}
	out, err := interpretProwler(res, cloudAcct)
	if err != nil {
		t.Fatalf("exit %d: %v\nstdout %.600s\nstderr %s", res.exitCode, err, res.stdout, res.stderr)
	}
	text := renderProwler(out, prowlerPlan{regions: []string{"us-east-1"}, limit: 500}, "", nil)
	for _, want := range []string{"AWS account 123456789012", "Prowler 5.55.0", "regions us-east-1", "iam_customer_attached_policy_no_administrative_privileges", "arn:aws:iam::123456789012:policy/demo-star", "s3_bucket_default_encryption", "arn:aws:s3:::sift-demo-public-bucket"} {
		if !strings.Contains(text, want) {
			t.Errorf("audit lacks %q:\n%.3000s", want, text)
		}
	}
	if out.Counts.Fail < 20 || out.Counts.Pass < 5 {
		t.Errorf("counts = %+v, want a real audit (>=20 failed, >=5 passed)", out.Counts)
	}
	for _, leak := range []string{"owner_id", "Xx1!demoDemoDemo"} {
		if strings.Contains(string(res.stdout), leak) {
			t.Errorf("the container printed %q from the raw record", leak)
		}
	}

	res, err = audit("999999999999")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interpretProwler(res, "999999999999"); !errors.Is(err, ErrCloudAccountMismatch) || !strings.Contains(err.Error(), cloudAcct) {
		t.Fatalf("a different approved account: exit %d, err %v", res.exitCode, err)
	}
}

const cloudProbeMain = `
import json, socket
import boto3
from botocore.config import Config
os.environ["HTTPS_PROXY"] = os.environ["https_proxy"] = "http://%s:x@127.0.0.1:%d" % (sys.argv[1], PORT)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "localhost,127.0.0.1,::1"
start_relay()
out = {"ifaces": [name for _, name in socket.if_nameindex()]}
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    out["direct"] = "connected"
except OSError:
    out["direct"] = "blocked"
try:
    boto3.client("sts", region_name="us-east-1", endpoint_url="https://example.com", config=Config(connect_timeout=15, read_timeout=30, retries={"max_attempts": 1})).get_caller_identity()
    out["example"] = "reached"
except Exception as exc:
    out["example"] = type(exc).__name__ + ": " + str(exc)[:160]
try:
    boto3.client("sts", region_name="us-east-1", config=Config(connect_timeout=15, read_timeout=30, retries={"max_attempts": 1})).get_caller_identity()
    out["aws"] = "accepted"
except Exception as exc:
    out["aws"] = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
print(json.dumps(out))
`

func internetReachable(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", "sts.amazonaws.com:443", 10*time.Second)
	if err != nil {
		t.Skipf("no route to AWS from this host: %v", err)
	}
	_ = c.Close()
}

// With no network of its own, the container reaches AWS through the relay & the allow-listed
// proxy: AWS answers a call made with fake credentials, & any other host is refused.
func TestRealCloudContainerReachesOnlyAWSAPIDomains(t *testing.T) {
	h, ep, bin := cloudRealHost(t)
	internetReachable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	px, err := egress.Start(egress.Policy{Allow: cloudAllowedHosts}, egress.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	if err := px.ListenUnix(filepath.Join(testenv.TempDir(t), "egress.sock")); err != nil {
		t.Fatal(err)
	}
	fake := CloudCredentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}

	probe := strings.Replace(prowlerRunScript, "if __name__ == \"__main__\":\n    main()\n", cloudProbeMain, 1)
	if probe == prowlerRunScript {
		t.Fatal("the script's entry point changed; update cloudProbeMain")
	}
	token := egress.NewToken()
	px.Ask(token, nil)
	saved := ep
	h2 := *h
	h2.ep = saved
	args := withContainerUser(bin, h.runArgs(ep, "sift-realbin-cloud-probe", px.SocketPath(), false, []string{token}))
	args = slices.Replace(args, slices.Index(args, prowlerRunScript), slices.Index(args, prowlerRunScript)+1, probe)
	res, err := runContainerEnv(ctx, bin, args, []string{"AWS_ACCESS_KEY_ID=" + fake.AccessKeyID, "AWS_SECRET_ACCESS_KEY=" + fake.SecretAccessKey}, 4*time.Minute, ErrCloudTimeout)
	if err != nil || res.exitCode != 0 {
		t.Fatalf("probe: %v exit %d\n%s\n%s", err, res.exitCode, res.stdout, res.stderr)
	}
	var got struct {
		Ifaces  []string `json:"ifaces"`
		Direct  string   `json:"direct"`
		Example string   `json:"example"`
		AWS     string   `json:"aws"`
	}
	if err := json.Unmarshal(res.stdout, &got); err != nil {
		t.Fatalf("%v: %s", err, res.stdout)
	}
	if !slices.Equal(got.Ifaces, []string{"lo"}) {
		t.Errorf("the container has interfaces %v, want loopback only", got.Ifaces)
	}
	if got.Direct != "blocked" {
		t.Errorf("a direct connection to the internet = %q", got.Direct)
	}
	if !strings.HasPrefix(got.Example, "ProxyConnectionError") {
		t.Errorf("a non-AWS host through the proxy = %q, want the tunnel refused", got.Example)
	}
	if got.AWS != "InvalidClientTokenId" {
		t.Errorf("AWS did not answer the fake credentials through the relay & proxy: %q", got.AWS)
	}
	refused := px.Refusals(token)
	if !slices.ContainsFunc(refused, func(r string) bool { return strings.Contains(r, "example.com") }) {
		t.Errorf("the proxy did not record the refusal of example.com under the token: %v (untokened: %v)", refused, px.Refusals(""))
	}

	// The production path itself: the real script with credentials AWS rejects.
	runToken := egress.NewToken()
	r, err := h.runIn(ctx, ep, bin, px.SocketPath(), fake, []string{cloudAcct, runToken, "2000", "aws"}, 4*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interpretProwler(r, cloudAcct); !errors.Is(err, ErrCloudIdentity) || !strings.Contains(err.Error(), "InvalidClientTokenId") {
		t.Fatalf("production path: exit %d, err %v, stdout %s", r.exitCode, err, r.stdout)
	}
}
