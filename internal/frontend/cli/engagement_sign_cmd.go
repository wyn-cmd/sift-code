package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// engagementSign signs a finished report with the user's own key. It is a
// command, not a tool: the signature says a person stands behind the file.
func engagementSign(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, engagementUsage)
		return 2
	}
	root, _ := os.Getwd()
	tester := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.Tester
	sigPath, err := sift.SignReport(config.EngagementDir(), root, args[0], tester, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	pub, _ := sift.ReportSigningPublicKey(config.EngagementDir())
	fmt.Fprintf(stdout, "signed %s\nsignature: %s\npublic key: %s\n", args[0], sigPath, pub)
	fmt.Fprintln(stdout, "Give the reader the public key through a channel other than the report: a signature only proves the holder of that key signed the file.")
	return 0
}

// engagementVerifyReport checks a report against its signature. Only a key the
// reader supplied, or the one on this machine, counts as trusted.
func engagementVerifyReport(args []string, stdout, stderr io.Writer) int {
	var file string
	trusted := map[string]string{}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--pubkey" && i+1 < len(args):
			i++
			key, err := readPublicKeyArg(args[i])
			if err != nil {
				fmt.Fprintln(stderr, "engagement:", err)
				return 2
			}
			trusted["a key you supplied"] = key
		case file == "" && !strings.HasPrefix(args[i], "-"):
			file = args[i]
		default:
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
	}
	if file == "" {
		fmt.Fprintln(stderr, engagementUsage)
		return 2
	}
	if local, err := localPublicKey(); err == nil {
		trusted["this machine's signing key"] = local
	}
	res, err := sift.VerifyReport(file, trusted)
	if err != nil {
		fmt.Fprintln(stderr, "engagement:", err)
		return 1
	}
	fmt.Fprintf(stdout, "report: %s\nsigned: %s by %s with key %s\n", res.File, res.SignedAt, orNone(res.SignedBy), res.KeyID)
	if res.LedgerHead != "" {
		fmt.Fprintf(stdout, "ledger head when signed: %s\n", res.LedgerHead)
	}
	fmt.Fprintf(stdout, "file: %s\nsignature: %s\nkey: %s\n", pick(res.FileMatches, "matches the file that was signed", "DOES NOT MATCH the file that was signed"),
		pick(res.SignatureOK, "valid", "INVALID"), pick(res.KeyTrusted, "trusted ("+res.TrustedSource+")", "NOT TRUSTED: it is neither a key you supplied nor this machine's; pass --pubkey KEY"))
	if !res.OK() {
		return 1
	}
	return 0
}

func localPublicKey() (string, error) {
	if _, err := sift.ExportReportSigningKey(config.EngagementDir()); err != nil {
		return "", err
	}
	return sift.ReportSigningPublicKey(config.EngagementDir())
}

// readPublicKeyArg takes a public key as 64 hex characters or as a file holding them.
func readPublicKeyArg(arg string) (string, error) {
	key := strings.TrimSpace(arg)
	if raw, err := os.ReadFile(arg); err == nil {
		key = strings.TrimSpace(string(raw))
	} else if !errors.Is(err, os.ErrNotExist) && len(key) != 64 {
		return "", err
	}
	if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
		return "", errors.New("--pubkey wants 64 hex characters or a file holding them")
	}
	return strings.ToLower(key), nil
}

func pick(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func orNone(s string) string {
	if s == "" {
		return "(not recorded)"
	}
	return s
}
