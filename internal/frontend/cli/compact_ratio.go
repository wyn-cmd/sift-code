package cli

import (
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/config"
)

func compactRatioPercentageRequirement() string {
	return fmt.Sprintf("percentage above %g and below %g", config.CompactRatioMin*100, config.CompactRatioMax*100)
}

func parseCLICompactRatio(value string) (float64, error) {
	typed := strings.TrimSpace(value)
	percent, err := strconv.ParseFloat(typed, 64)
	ratio := percent / 100
	if exact, ok := new(big.Rat).SetString(typed); err == nil && percent > 0 && percent < 100 && ok {
		ratio, _ = exact.Quo(exact, big.NewRat(100, 1)).Float64()
	}
	if err == nil {
		err = config.ValidateCompactRatio(ratio)
	}
	if err != nil {
		return 0, fmt.Errorf("compact ratio must be a %s: %w", compactRatioPercentageRequirement(), err)
	}
	return ratio, nil
}

func parseCLICompactMode(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "auto":
		return config.CompactModeAuto, true
	case "fixed":
		return config.CompactModeFixed, true
	}
	return "", false
}

func configCompactRatioCommand(args []string) int {
	fs := flag.NewFlagSet("config compact-ratio", flag.ContinueOnError)
	local := fs.Bool("local", false, "write ./reasonix.toml instead of the user config")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) > 1 {
		configCompactRatioUsage()
		return 2
	}
	if len(rest) == 0 {
		cfg, err := config.LoadForRootReadOnly(".")
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 1
		}
		printCompactRatioSetting(cfg, compactRatioSource())
		return 0
	}
	mode, isMode := parseCLICompactMode(rest[0])
	var ratio float64
	if !isMode {
		var err error
		ratio, err = parseCLICompactRatio(rest[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 2
		}
		mode = config.CompactModeFixed
	}
	path := config.UserConfigPath()
	scope := "user"
	if *local {
		path = config.ProjectConfigPath(".")
		scope = "project"
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, "cannot resolve config path")
		return 1
	}
	unlock, err := config.LockConfigFileEdits(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	defer unlock()
	if *local {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			var savedMode string
			var savedRatio float64
			if isMode {
				savedMode, err = config.SaveMinimalProjectCompactMode(path, mode)
				savedRatio = config.Default().Agent.CompactRatio
			} else {
				savedRatio, err = config.SaveMinimalProjectCompactRatio(path, ratio)
				savedMode = config.CompactModeFixed
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
				return 1
			}
			printCompactRatioMode(savedMode, savedRatio, scope+": "+displayPath(path))
			return 0
		} else if err != nil {
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 1
		}
	}
	cfg, err := config.LoadForEditReadOnlyStrict(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	if err := cfg.SetCompactMode(mode); err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 2
	}
	if !isMode {
		if err := cfg.SetCompactRatio(ratio); err != nil {
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 2
		}
	}
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	printCompactRatioMode(cfg.Agent.CompactMode, cfg.Agent.CompactRatio, scope+": "+displayPath(path))
	return 0
}

func printCompactRatioSetting(cfg *config.Config, source string) {
	printCompactRatioMode(cfg.Agent.CompactMode, cfg.Agent.CompactRatio, source)
}

const compactRatioGuidance = "  Ratios: 90% (default) favors context quality; 70% is a compromise; 50% is recommended for saving if losing earlier context is acceptable."

func printCompactRatioMode(mode string, ratio float64, source string) {
	if mode == config.CompactModeAuto {
		fmt.Printf("compact_ratio = auto (fallback %s, %s)\n", formatCompactRatioPercent(ratio), source)
		fmt.Println("  Estimated early fold at 70% for sessions that can pass 90% of the window (900K tokens on a 1M-token window) or fold in multiples.")
		fmt.Println(compactRatioGuidance)
		return
	}
	fmt.Printf("compact_ratio = %s (%s)\n", formatCompactRatioPercent(ratio), source)
	fmt.Println(compactRatioGuidance)
}

func compactRatioSource() string {
	defines := func(path string) bool {
		return config.ConfigFileDefinesCompactRatio(path) || config.ConfigFileDefinesCompactMode(path)
	}
	if path := config.ProjectConfigPath("."); defines(path) {
		return "project: " + displayPath(path)
	}
	if path := config.UserConfigPath(); path != "" && defines(path) {
		return "user: " + displayPath(path)
	}
	return "built-in default"
}

func formatCompactRatioPercent(ratio float64) string {
	value := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", ratio*100), "0"), ".")
	return value + "%"
}
