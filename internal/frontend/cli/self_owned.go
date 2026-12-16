package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// startOperator turns --self-owned into the operator composition after the user attests ownership.
func startOperator(f *tuiFlags, workspaceRoot string) int {
	if !*f.selfOwned {
		return 0
	}
	if c := *f.agentComposition; c != "" && c != agentcomposition.BuiltinOperator {
		return tuiUsageError(fmt.Errorf("--self-owned starts %s and cannot be combined with --agent-composition %s", agentcomposition.BuiltinOperator, c))
	}
	*f.agentComposition = agentcomposition.BuiltinOperator
	sift.UseLedgerKeyDir(workspaceRoot, config.EngagementDir())
	if err := attestSelfOwned(config.UserConfigPath(), workspaceRoot, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	return 0
}

// attestSelfOwned asks the user, at the terminal before the session starts, to
// attest that the systems they will test are their own. The model never sees this
// prompt & cannot answer it. A blank name or any answer but yes refuses.
func attestSelfOwned(configPath, workspaceRoot string, in io.Reader, out io.Writer) error {
	unlock := config.LockUserConfigEdits()
	defer unlock()
	cfg := config.LoadForEdit(configPath)
	if err := engagementSettings(cfg.Sift.Engagement).CheckAuthorised(); err == nil {
		fmt.Fprintf(out, "Engagement: %s\n", engagementSettings(cfg.Sift.Engagement).Authority())
		return nil
	}
	sc := bufio.NewScanner(in)
	ask := func(prompt string) string {
		fmt.Fprint(out, prompt)
		if !sc.Scan() {
			return ""
		}
		return strings.TrimSpace(sc.Text())
	}
	fmt.Fprintln(out, "Operator mode: active scans need a recorded authorisation.")
	fmt.Fprintln(out, "This records, in your user config & the engagement ledger, that the systems you test are your own.")
	name := ask("Your name (required): ")
	if name == "" {
		return fmt.Errorf("a name is required to attest that the targets are your own; nothing was recorded")
	}
	if !strings.EqualFold(ask("Type yes to confirm the targets are systems you own: "), "yes") {
		return fmt.Errorf("not confirmed; nothing was recorded")
	}
	cfg.Sift.Engagement.Record(true, "", name, "", "")
	if err := cfg.SaveTo(configPath); err != nil {
		return err
	}
	return sift.AppendLedgerNote(workspaceRoot, "engagement authorisation entered by the user at the terminal: "+
		engagementSettings(cfg.Sift.Engagement).Authority()+"; attested by "+name)
}
