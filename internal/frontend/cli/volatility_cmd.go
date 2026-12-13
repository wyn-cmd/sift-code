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

const volatilityUsage = "usage: sift-code volatility <status|pull> [--root DIR]"

// volatilityCommand reports on and pulls the isolated Volatility 3 container
// image used by volatility_inspect. Pull is explicit so analysis never touches
// the network.
func volatilityCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "status" && args[0] != "pull") {
		fmt.Fprintln(stderr, volatilityUsage)
		return 2
	}
	fs := flag.NewFlagSet("volatility "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root for config resolution")
	if code, ok := parseCommandFlags(fs, args[1:]); !ok {
		return code
	}
	cfg, err := config.LoadForRoot(*root)
	if err != nil {
		cfg = config.Default()
	}
	v := cfg.Sift.Volatility
	ep := sift.VolatilityEndpoint{
		Runtime:    v.Runtime,
		Image:      v.Image,
		Memory:     v.MemoryOr(),
		CPUs:       v.CPUsOr(),
		SymbolsDir: v.SymbolsDir,
	}
	if args[0] == "pull" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if err := sift.PullVolatility(ctx, ep, stdout, stderr); err != nil {
			fmt.Fprintln(stderr, "volatility pull:", err)
			return 1
		}
		fmt.Fprintf(stdout, "volatility image ready: %s\n", ep.Image)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := sift.ProbeVolatility(ctx, ep)
	fmt.Fprint(stdout, renderVolatilityStatus(st))
	if st.Err != nil {
		return 1
	}
	return 0
}

func renderVolatilityStatus(st sift.VolatilityStatus) string {
	runtime := st.Runtime
	if runtime == "" {
		runtime = "none found"
	}
	symbols := "none"
	if st.SymbolsDir != "" {
		symbols = fmt.Sprintf("%s (found=%v)", st.SymbolsDir, st.SymbolsFound)
	}
	s := fmt.Sprintf("volatility: image %s (present=%v), runtime %s, limits %s RAM / %s CPUs, symbols %s\n",
		st.Image, st.ImagePresent, runtime, st.Memory, st.CPUs, symbols)
	if !st.ImagePresent && st.Err == nil {
		s += "  next: run sift-code volatility pull\n"
	}
	if st.Err != nil {
		s += fmt.Sprintf("  problem: %v\n", st.Err)
	}
	return s
}
