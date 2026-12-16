//go:build realbin

package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestRealOSVScannerOfflineNeedsADatabaseThenFindsTheCVE(t *testing.T) {
	needBin(t, "osv-scanner")
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{"go.mod": "module x\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.0\n"})
	// The sandbox gives each command a private /tmp, so a read-only cache must live under HOME.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	xdg, err := os.MkdirTemp(filepath.Join(home, ".cache"), "sift-realbin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(xdg) })
	t.Setenv("XDG_CACHE_HOME", xdg)
	cache := ResolveOSVCacheDir(os.Getenv)
	tl := newOSVScanTool(realHost(t, root), IntelEndpoint{}, OSVEndpoint{CacheDir: cache})
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{}`)); !errors.Is(err, ErrOSVNoDatabase) {
		t.Fatalf("an offline scan with no database: err = %v, want ErrOSVNoDatabase", err)
	}
	out := execTool(t, tl, `{"update_db":true}`)
	wantAll(t, out, "CVE-2020-14040", "golang.org/x/text@0.3.0", "(fixed: 0.3.3)")
	again := execTool(t, tl, `{}`)
	wantAll(t, again, "CVE-2020-14040")
}

func TestRealCheckovFindsIaCIssuesWithNoNetworkAndFlagsUnparsedFiles(t *testing.T) {
	needBin(t, "checkov")
	root := testenv.TempDir(t)
	writeFiles(t, root, map[string]string{
		"infra/main.tf":    "resource \"aws_security_group\" \"sg\" {\n  name = \"open\"\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
		"infra/Dockerfile": "FROM ubuntu:latest\n",
		"broken/b.tf":      "resource \"x\" {\n",
	})
	tl := newCheckovScanTool(realHost(t, root))
	out := execTool(t, tl, `{"path":"infra"}`)
	wantAll(t, out, "CKV_AWS_24 infra/main.tf", "CKV_DOCKER_7 infra/Dockerfile")
	wantNone(t, out, "WARNING")
	wantAll(t, execTool(t, tl, `{"path":"broken"}`), "WARNING: 1 files could not be parsed")
}
