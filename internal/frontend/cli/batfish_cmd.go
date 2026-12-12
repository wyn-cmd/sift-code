package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// batfishCommand reports on and stops the local Batfish container batfish_query starts. Stop removes only containers carrying sift-code's label.
func batfishCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "status" && args[0] != "stop") {
		fmt.Fprintln(stderr, "usage: sift-code batfish <status|stop> [--root DIR]")
		return 2
	}
	fs := flag.NewFlagSet("batfish "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root for config resolution")
	if code, ok := parseCommandFlags(fs, args[1:]); !ok {
		return code
	}
	cfg, err := config.LoadForRoot(*root)
	if err != nil {
		cfg = config.Default()
	}
	bf := cfg.Sift.Batfish
	ep := sift.BatfishEndpoint{Runtime: bf.Runtime, Port: bf.PortOr(), Memory: bf.MemoryOr()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if args[0] == "stop" {
		n, err := sift.StopBatfish(ctx, ep)
		if err != nil {
			fmt.Fprintln(stderr, "batfish stop:", err)
			return 1
		}
		fmt.Fprintf(stdout, "removed %d %s container(s)\n", n, sift.BatfishContainerName)
		return 0
	}
	st := sift.ProbeBatfish(ctx, ep)
	fmt.Fprint(stdout, renderBatfishStatus(st))
	if st.Err != nil {
		return 1
	}
	return 0
}

func renderBatfishStatus(st sift.BatfishStatus) string {
	runtime := st.Runtime
	if runtime == "" {
		runtime = "none found"
	}
	s := fmt.Sprintf("batfish: %s answering=%v, runtime %s, sift-code containers %d\n", st.Address, st.Answering, runtime, st.Managed)
	if st.Err != nil {
		s += fmt.Sprintf("  problem: %v\n", st.Err)
	}
	return s
}
