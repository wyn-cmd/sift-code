package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

const cloudUsage = "usage: sift-code cloud <status|pull|stop|scope list|scope add ACCOUNT...|scope remove ACCOUNT...> [--root DIR]"

// cloudCommand reports on, pulls, & cleans up the container behind prowler_scan, & manages
// the AWS accounts it may audit without asking. Pull is explicit so an audit itself never
// downloads anything.
func cloudCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, cloudUsage)
		return 2
	}
	if args[0] == "scope" {
		return editScope(args[1:], stdout, stderr, scopeList{
			usage: cloudUsage, empty: "prowler_scan scope is empty: every AWS account is asked about",
			get:       func(c *config.Config) *[]string { return &c.Sift.Cloud.Scope },
			normalize: sift.NormalizeCloudScopeEntry,
		})
	}
	if args[0] != "status" && args[0] != "pull" && args[0] != "stop" {
		fmt.Fprintln(stderr, cloudUsage)
		return 2
	}
	fs := flag.NewFlagSet("cloud "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root for config resolution")
	if code, ok := parseCommandFlags(fs, args[1:]); !ok {
		return code
	}
	cfg, err := config.LoadForRoot(*root)
	if err != nil {
		cfg = config.Default()
	}
	c := cfg.Sift.Cloud
	ep := sift.CloudEndpoint{Runtime: c.Runtime, Image: c.Image, Memory: c.MemoryOr(), CPUs: c.CPUsOr(), Region: c.RegionOr()}
	switch args[0] {
	case "pull":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		image, err := sift.PullCloud(ctx, ep, stdout, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "cloud pull:", err)
			return 1
		}
		fmt.Fprintf(stdout, "prowler image ready: %s\n", image)
		return 0
	case "stop":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		n, err := sift.StopCloud(ctx, ep)
		if err != nil {
			fmt.Fprintln(stderr, "cloud stop:", err)
			return 1
		}
		fmt.Fprintf(stdout, "removed %d cloud posture container(s)\n", n)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := sift.ProbeCloud(ctx, ep)
	fmt.Fprint(stdout, renderCloudStatus(st, c, *root))
	if st.Err != nil {
		return 1
	}
	return 0
}

func renderCloudStatus(st sift.CloudStatus, c config.CloudConfig, root string) string {
	rt := st.Runtime
	if rt == "" {
		rt = "none found"
	}
	key, secret, token := c.CredentialEnvs()
	set := func(name string) string {
		if config.ResolveCredentialForRoot(root, name).Set {
			return "set"
		}
		return "not set"
	}
	scope := "empty: every account is asked about"
	if len(c.Scope) > 0 {
		scope = strings.Join(c.Scope, ", ")
	}
	s := fmt.Sprintf("cloud posture (AWS): runtime %s, limits %s RAM / %s CPUs, default region %s\n  image: %s (present=%v)\n  credentials: %s %s, %s %s, %s %s (optional)\n  scope: %s\n",
		rt, st.Memory, st.CPUs, st.Region, st.Image, st.ImagePresent, key, set(key), secret, set(secret), token, set(token), scope)
	if runtime.GOOS != "linux" {
		s += "  problem: prowler_scan runs on Linux only; its route to AWS is a bind-mounted socket\n"
	}
	if st.Err == nil && !st.ImagePresent {
		s += "  next: run sift-code cloud pull (the image is about 3.4 GB on disk)\n"
	}
	if st.Err != nil {
		s += fmt.Sprintf("  problem: %v\n", st.Err)
	}
	return s
}
