package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

const diskUsage = "usage: sift-code disk <status|pull [sleuthkit|plaso]|stop> [--root DIR]"

// diskCommand reports on, pulls, & cleans up the isolated containers behind
// disk_inspect & plaso_timeline. Pull is explicit so analysis never touches the
// network.
func diskCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "status" && args[0] != "pull" && args[0] != "stop") {
		fmt.Fprintln(stderr, diskUsage)
		return 2
	}
	verb, rest, component := args[0], args[1:], ""
	if verb == "pull" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		component, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("disk "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root for config resolution")
	if code, ok := parseCommandFlags(fs, rest); !ok {
		return code
	}
	cfg, err := config.LoadForRoot(*root)
	if err != nil {
		cfg = config.Default()
	}
	d := cfg.Sift.Disk
	ep := sift.DiskEndpoint{Runtime: d.Runtime, TSKImage: d.TSKImage, PlasoImage: d.PlasoImage, Memory: d.MemoryOr(), CPUs: d.CPUsOr()}
	switch verb {
	case "pull":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		images, err := sift.PullDisk(ctx, ep, component, stdout, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "disk pull:", err)
			return 1
		}
		fmt.Fprintf(stdout, "disk forensics images ready: %s\n", strings.Join(images, ", "))
		return 0
	case "stop":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		n, err := sift.StopDisk(ctx, ep)
		if err != nil {
			fmt.Fprintln(stderr, "disk stop:", err)
			return 1
		}
		fmt.Fprintf(stdout, "removed %d disk forensics container(s)\n", n)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := sift.ProbeDisk(ctx, ep)
	fmt.Fprint(stdout, renderDiskStatus(st))
	if st.Err != nil {
		return 1
	}
	return 0
}

func renderDiskStatus(st sift.DiskStatus) string {
	runtime := st.Runtime
	if runtime == "" {
		runtime = "none found"
	}
	s := fmt.Sprintf("disk forensics: runtime %s, limits %s RAM / %s CPUs\n  sleuthkit: image %s (present=%v)\n  plaso:     image %s (present=%v)\n",
		runtime, st.Memory, st.CPUs, st.TSKImage, st.TSKPresent, st.PlasoImage, st.PlasoPresent)
	if st.Err == nil && (!st.TSKPresent || !st.PlasoPresent) {
		s += "  next: run sift-code disk pull\n"
	}
	if st.Err != nil {
		s += fmt.Sprintf("  problem: %v\n", st.Err)
	}
	return s
}
