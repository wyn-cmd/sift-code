package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// engagementKey manages the HMAC key that keys the engagement ledger: it lives
// in the user's state directory, never in a workspace, & never reaches a tool.
func engagementKey(args []string, in io.Reader, stdout, stderr io.Writer) int {
	root, _ := os.Getwd()
	if len(args) == 0 {
		fmt.Fprintln(stderr, engagementUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return keyStatus(root, stdout, stderr)
	case "public":
		pub, err := sift.ReportSigningPublicKey(config.EngagementDir())
		if err != nil {
			return keyFail(stderr, err)
		}
		fmt.Fprintln(stdout, pub)
		return 0
	case "export":
		export, what := sift.ExportLedgerKey, "ledger key"
		if len(args) == 2 && args[1] == "--signing" {
			export, what = sift.ExportReportSigningKey, "report signing key"
		}
		key, err := export(config.EngagementDir())
		if err != nil {
			return keyFail(stderr, err)
		}
		fmt.Fprintf(stderr, "engagement: this is the %s. Keep it where no one else can read it; anyone who holds it can write what verifies.\n", what)
		fmt.Fprintln(stdout, key)
		return 0
	case "import":
		return keyImport(args[1:], in, stdout, stderr)
	case "forget":
		if err := sift.ForgetLedgerWitness(root); err != nil {
			return keyFail(stderr, err)
		}
		fmt.Fprintln(stdout, "forgot the host's record of this workspace's ledger; the next entry starts a new one")
		return 0
	}
	fmt.Fprintln(stderr, engagementUsage)
	return 2
}

func keyStatus(root string, stdout, stderr io.Writer) int {
	info, err := sift.LedgerKeyStatus(root)
	if info.Dir == "" {
		return keyFail(stderr, err)
	}
	fmt.Fprintf(stdout, "key directory: %s\n", info.Dir)
	if info.Present {
		fmt.Fprintln(stdout, "ledger key: present")
	} else {
		fmt.Fprintln(stdout, "ledger key: none yet; the first ledger entry creates it")
	}
	if info.WitnessPresent {
		fmt.Fprintf(stdout, "witness: the host last wrote entry %d of this workspace's ledger\n", info.WitnessSeq)
	} else {
		fmt.Fprintln(stdout, "witness: none for this workspace")
	}
	if info.SigningKeyPresent {
		fmt.Fprintln(stdout, "report signing key: present")
	} else {
		fmt.Fprintln(stdout, "report signing key: none yet; the first signature creates it")
	}
	if err != nil {
		return keyFail(stderr, err)
	}
	return 0
}

func keyImport(args []string, in io.Reader, stdout, stderr io.Writer) int {
	force, signing := false, false
	var file string
	for _, a := range args {
		switch {
		case a == "--force":
			force = true
		case a == "--signing":
			signing = true
		case file == "" && !strings.HasPrefix(a, "-"):
			file = a
		default:
			fmt.Fprintln(stderr, engagementUsage)
			return 2
		}
	}
	var raw []byte
	var err error
	if file == "" {
		raw, err = io.ReadAll(io.LimitReader(in, 4096))
	} else {
		raw, err = os.ReadFile(file)
	}
	if err != nil {
		return keyFail(stderr, err)
	}
	install, what := sift.ImportLedgerKey, "ledger key"
	if signing {
		install, what = sift.ImportReportSigningKey, "report signing key"
	}
	if err := install(config.EngagementDir(), string(raw), force); err != nil {
		return keyFail(stderr, err)
	}
	fmt.Fprintf(stdout, "%s installed\n", what)
	return 0
}

func keyFail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "engagement:", err)
	return 1
}
