package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/surface"
	"reasonix/internal/frontend/serve"
	"reasonix/internal/frontend/termrender"
	"reasonix/internal/frontend/tui"
	"reasonix/internal/session/control"
	"reasonix/internal/state/sessionstore"
)

// tuiBase is the route prefix of the one runtime a terminal session drives.
// The host name is never resolved: the in-process transport answers it.
const tuiBase = "http://reasonix.local/rt/r1"

// runTUI starts the terminal UI on a kernel in this process. The UI reaches
// the kernel through the same routes Studio uses, over a transport that opens
// no port, so there is nothing on the machine to authenticate against.
func runTUI(args []string, version string) int {
	defer closeCLIUsageCatalogs()
	f := newTUIFlags()
	if code, ok := parseCommandFlags(f.fs, normalizeOptionalResumeArg(args)); !ok {
		return code
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		if hint := minttyHint(os.Stdin, os.Stdout, onCygwinPty); hint != "" {
			fmt.Fprint(os.Stderr, hint)
			return 2
		}
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, "sift-code tui needs an interactive terminal; use `sift-code run` for scripts")
		return 2
	}
	updateOffer := startStartupUpdateCheck(version)
	profile, err := f.runtimeProfile()
	if err != nil {
		return tuiUsageError(err)
	}
	permissions, allowed, permissionsSet, err := f.permissions()
	if err != nil {
		return tuiUsageError(err)
	}
	origWD, origWDErr := os.Getwd()
	if rc := chdirTo(*f.dir); rc != 0 {
		return rc
	}
	workspaceRoot, err := workspaceRootForDir(*f.dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	if rc := startOperator(f, workspaceRoot); rc != 0 {
		return rc
	}
	resumePath, ambiguous, err := tuiResolveResume(workspaceRoot, *f.resume, *f.cont, *f.copy)
	if err != nil {
		reportResumeQueryError(os.Stderr, err)
		return 1
	}
	termrender.ConfigureThemeFromConfigForTTYOutput()
	restoreLog := routeLogsAwayFromTerminal()
	defer restoreLog()

	ctx := context.Background()
	leases := control.NewSessionLeaseKeeper()
	defer leases.Release()
	var resumed *sessionstore.Session
	if resumePath != "" {
		if err := leases.Rebind(resumePath); err != nil {
			if errors.Is(err, sessionstore.ErrSessionLeaseHeld) {
				err = errors.New(control.SessionInUseMessage(err) + "; " + control.SessionLeaseCloseHint)
			}
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 1
		}
		if resumed, err = loadResumableSession(resumePath); err != nil {
			fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
			return 1
		}
	}
	bc := serve.NewBroadcaster()
	cfg, _ := config.Load()
	ctrl, err := setupProfileWithOverrides(ctx, *f.model, *f.maxSteps, false, withNotifications(bc, cfg), profile, cliBuildOverrides{
		AgentComposition: freshCompositionName(*f.agentComposition, resumed), Composition: resumedComposition(resumed),
		Version: version, WorkspaceRoot: workspaceRoot, OnSessionRecovered: cliSessionRecoveredHandler(leases),
		Effort: f.effortOverride(), RedactOverride: f.redactOverride(), PermissionAllow: allowed, AdditionalDirs: f.addDirs,
		NewConversation: resumePath == "",
		DiagnosticSink:  bc,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	defer ctrl.Close()
	SetTaskJobKiller(ctrlKillerAdapter{ctrl})
	if resumed != nil {
		_ = ctrl.Resume(resumed, resumePath)
	}
	home := config.Roots{}.Home()
	if err := settleTUIPosture(ctrl, permissions, permissionsSet, home, bufio.NewScanner(os.Stdin), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	if permissions.plan {
		ctrl.SetPlanMode(true)
	}
	ctrl.EnsureSessionPath()
	if err := rebindCLIControllerAuthority(leases, ctrl); err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, control.SessionInUseMessage(err)+"; "+control.SessionLeaseCloseHint)
		return 1
	}
	hub := serve.NewHub(serve.HubOptions{Surface: surface.CLI})
	defer hub.Shutdown()
	adoptFirstPane(hub, ctrl, bc, bc, leases)
	hub.EnableProviderSetupInProcess()

	if code, handled := finishStartupUpdate(updateOffer, origWD, origWDErr, hub, ctrl, leases, restoreLog); handled {
		return code
	}
	err = tui.Run(ctx, tui.Options{
		Client:        &tui.Client{HTTP: hub.InProcessClient(), Base: tuiBase},
		Version:       version,
		Prompt:        strings.Join(f.fs.Args(), " "),
		Restore:       resumed != nil,
		PickSession:   *f.resume == resumePickerSentinel || ambiguous != nil,
		PickAmong:     ambiguousSessionPaths(ambiguous),
		Inline:        *f.inline,
		HideTurnUsage: cfg != nil && !cfg.UI.ShowTurnUsage,
		ShowReceipt:   cfg != nil && cfg.UI.ShowReceipt,
		AutoSubmit:    cfg != nil && cfg.AutoSubmit,
		CommandMode:   cfg != nil && cfg.UICommandMode(),
		QuitCommands:  builtinSlashNames("/quit"),
		Statusline:    statuslineRunner(cfg),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.M.ErrorPrefix, err)
		return 1
	}
	return 0
}

// finishStartupUpdate tears down the TUI runtime & re-execs when the user
// accepted an offered update; handled reports whether the caller should return.
func finishStartupUpdate(
	offer <-chan *startupUpdateOffer,
	origWD string,
	origWDErr error,
	hub *serve.Hub,
	ctrl *control.Controller,
	leases *control.SessionLeaseKeeper,
	restoreLog func(),
) (code int, handled bool) {
	if !offerStartupUpdate(offer, os.Stdin, os.Stdout) {
		return 0, false
	}
	hub.Shutdown()
	ctrl.Close()
	leases.Release()
	restoreLog()
	if origWDErr == nil {
		_ = os.Chdir(origWD)
	}
	if err := reexecUpdatedBinary(); err != nil {
		fmt.Fprintf(os.Stderr, "%s failed to start updated sift-code: %v\n", i18n.M.ErrorPrefix, err)
		return 1, true
	}
	return 0, true
}

// tuiResolveResume answers which session the UI starts in. A query several
// sessions match is not an error here: the UI offers those matches in its
// picker, unless --copy is set, since the picker resumes in place.
func tuiResolveResume(workspaceRoot, resume string, cont, copySession bool) (string, *ambiguousSessionQueryError, error) {
	resumePath, startedFresh, err := tuiResumePath(workspaceRoot, resume, cont)
	var ambiguous *ambiguousSessionQueryError
	if errors.As(err, &ambiguous) && !copySession {
		return "", ambiguous, nil
	}
	// --copy duplicates a resolved session. Only a --continue that found nothing
	// starts fresh (startedFresh), where --copy is skipped; anything else with no
	// session to duplicate — the picker, or --copy alone — stays a usage error.
	if err == nil && copySession && !startedFresh {
		resumePath, err = tuiCopyResume(resumePath)
	}
	return resumePath, nil, err
}

func ambiguousSessionPaths(e *ambiguousSessionQueryError) []string {
	if e == nil {
		return nil
	}
	paths := make([]string, len(e.Matches))
	for i, s := range e.Matches {
		paths[i] = s.Path
	}
	return paths
}

func tuiResumePath(workspaceRoot, resume string, cont bool) (string, bool, error) {
	sessionDir := resolveCLISessionDirFor(workspaceRoot)
	if q := strings.TrimSpace(resume); q != "" {
		path, err := resolveSessionQuery(sessionDir, q)
		return path, false, err
	}
	if !cont {
		return "", false, nil
	}
	reclaimCLIRecoveryBranches(sessionDir)
	session, ok := mostRecentSession(sessionDir)
	if !ok {
		// --continue that found nothing starts a fresh session instead of failing,
		// so the UI opens with no resumed history.
		fmt.Fprintln(os.Stderr, i18n.M.NoSessionToResumeStartingNew)
		return "", true, nil
	}
	return session.Path, false, nil
}

// routeLogsAwayFromTerminal sends the kernel's logging to a file for as long
// as the UI owns the screen: a line written to stderr lands in the middle of
// the frame the UI is drawing.
func routeLogsAwayFromTerminal() func() {
	prev := slog.Default()
	path := filepath.Join(config.ReasonixHomeDir(), "logs", "tui.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return func() { slog.SetDefault(prev) }
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return func() { slog.SetDefault(prev) }
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(f, nil)))
	return func() {
		slog.SetDefault(prev)
		_ = f.Close()
	}
}

// tuiCopyResume gives --copy a session of its own to continue in.
func tuiCopyResume(resumePath string) (string, error) {
	if resumePath == "" || resumePath == resumePickerSentinel {
		return "", errors.New("--copy requires --resume or --continue")
	}
	return copySessionForWriting(resumePath)
}

// adoptFirstPane binds the TUI's controller to the in-process hub as its first pane.
func adoptFirstPane(hub *serve.Hub, ctrl *control.Controller, bc *serve.Broadcaster, paneSink event.Sink, leases *control.SessionLeaseKeeper) {
	srv := serve.New(ctrl, bc)
	srv.SetPaneSink(paneSink)
	_ = srv.SetSessionLeases(leases)
	_, _ = hub.Adopt(srv, bc)
}
