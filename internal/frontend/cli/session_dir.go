package cli

import (
	"fmt"
	"os"

	"reasonix/internal/frontend/clisession"
	"reasonix/internal/session/control"
	"reasonix/internal/state/sessionstore"
)

// resolveCLISessionDir is the session dir for a CLI invocation with no --dir.
func resolveCLISessionDir() string { return clisession.DirFor("") }

// The session helpers a run shares with the scheduled child live in clisession;
// these keep the command line's own call sites reading as they always did.
func resolveCLISessionDirFor(workspaceRoot string) string { return clisession.DirFor(workspaceRoot) }

func rebindCLIControllerAuthority(leases *control.SessionLeaseKeeper, ctrl *control.Controller) error {
	return clisession.RebindAuthority(leases, ctrl)
}

func reclaimCLIRecoveryBranches(dir string) { clisession.ReclaimRecoveryBranches(dir) }

func bindRunSession(ctrl *control.Controller, leases *control.SessionLeaseKeeper, resumed *sessionstore.Session, resumePath string) error {
	return clisession.BindRun(ctrl, leases, resumed, resumePath)
}

// workspaceRootForDir is the root --dir pins; it runs after chdirTo, so the
// working directory is that root. Empty dir means no override. A Getwd failure
// is returned rather than swallowed: falling back to "" would silently resolve
// the git root instead and break the explicit --dir guarantee.
func workspaceRootForDir(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve --dir workspace root: %w", err)
	}
	return wd, nil
}
