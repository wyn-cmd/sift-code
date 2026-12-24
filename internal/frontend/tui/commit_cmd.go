package tui

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	tea "charm.land/bubbletea/v2"

	"reasonix/internal/base/i18n"
	"reasonix/internal/base/textutil"
)

// commitFilesShown caps the files a review lists before it counts the rest.
const commitFilesShown = 12

// CommitFile is one staged path of a proposal.
type CommitFile struct {
	Path      string `json:"path"`
	Status    string `json:"status"`
	Sensitive bool   `json:"sensitive"`
}

// CommitProposal is the staged set and the message drafted for it. Fingerprint
// names that set: a commit of any other is refused.
type CommitProposal struct {
	Message        string       `json:"message"`
	Fingerprint    string       `json:"fingerprint"`
	Files          []CommitFile `json:"files"`
	ContentSecrets bool         `json:"contentSecrets"`
}

func (p CommitProposal) sensitive() []string {
	var out []string
	for _, f := range p.Files {
		if f.Sensitive {
			out = append(out, textutil.StripHiddenControls(f.Path))
		}
	}
	return out
}

func (p CommitProposal) warned() bool { return p.ContentSecrets || len(p.sensitive()) > 0 }

// ProposeCommit reads the staged set. The session's model drafts a message for
// it only when draft is set.
func (c *Client) ProposeCommit(ctx context.Context, draft bool) (CommitProposal, error) {
	path := "/commit/propose"
	if !draft {
		path += "?draft=0"
	}
	var out CommitProposal
	err := c.do(ctx, http.MethodPost, path, nil, &out)
	return out, err
}

// Commit records the reviewed set and answers its hash and subject.
func (c *Client) Commit(ctx context.Context, message, fingerprint string, acknowledged bool) (hash, subject string, err error) {
	var out struct {
		Hash    string `json:"hash"`
		Subject string `json:"subject"`
	}
	err = c.do(ctx, http.MethodPost, "/commit", map[string]any{
		"message": message, "fingerprint": fingerprint, "acknowledgeSecrets": acknowledged,
	}, &out)
	return out.Hash, out.Subject, err
}

// StageAll moves every change into the index, or back out of it.
func (c *Client) StageAll(ctx context.Context, unstage bool) error {
	return c.do(ctx, http.MethodPost, "/changes/stage", map[string]bool{"all": true, "unstage": unstage}, nil)
}

// ChangedFiles counts what the work tree differs by.
func (c *Client) ChangedFiles(ctx context.Context) (int, error) {
	var out struct {
		Changes []struct{} `json:"changes"`
	}
	err := c.do(ctx, http.MethodGet, "/changes", nil, &out)
	return len(out.Changes), err
}

type (
	// commitReviewMsg is a staged set ready for the person's decision. typed is
	// the message they wrote; stagedAll says /commit staged the set itself.
	commitReviewMsg struct {
		prop      CommitProposal
		typed     string
		stagedAll bool
	}
	commitUnstagedMsg struct {
		files int
		typed string
	}
	committedMsg struct {
		hash, subject string
		push          bool
	}
)

// commitRun answers /commit. A typed message is used as written and costs no
// model call; without one the model drafts it.
func (m *model) commitRun(rest string) func() tea.Msg {
	typed, reviewed, running := strings.TrimSpace(m.pastes.plain(rest)), m.commitEdit, m.tr.Running
	m.commitEdit = nil
	return func() tea.Msg {
		switch {
		case running:
			return slashDoneMsg{level: "warn", text: i18n.M.CommitBusy}
		case typed != "" && reviewed != nil:
			return commitReviewMsg{prop: *reviewed, typed: typed}
		}
		return m.readStaged(typed, false)
	}
}

func (m *model) readStaged(typed string, stagedAll bool) tea.Msg {
	prop, err := m.client.ProposeCommit(m.ctx, typed == "")
	if err == nil {
		return commitReviewMsg{prop: prop, typed: typed, stagedAll: stagedAll}
	}
	if Code(err) != "commit.nothing_staged" || stagedAll {
		return commitFailure(err)
	}
	n, err := m.client.ChangedFiles(m.ctx)
	switch {
	case err != nil:
		return commitFailure(err)
	case n == 0:
		return slashDoneMsg{level: "info", text: i18n.M.CommitClean}
	}
	return commitUnstagedMsg{files: n, typed: typed}
}

func (m *model) onCommitUnstaged(msg commitUnstagedMsg) tea.Cmd {
	m.quick = newQuickPicker(fmt.Sprintf(i18n.M.CommitStageTitleFmt, msg.files), []chooseItem{
		{ID: "all", Label: i18n.M.CommitStageAll},
		{ID: "cancel", Label: i18n.M.CommitCancel},
	}, func(it chooseItem) tea.Cmd {
		if it.ID != "all" {
			return nil
		}
		return func() tea.Msg {
			if err := m.client.StageAll(m.ctx, false); err != nil {
				return commitFailure(err)
			}
			return m.readStaged(msg.typed, true)
		}
	})
	return nil
}

// onCommitReview commits a typed message at once: writing it was the decision.
// A drafted one, or a set that may hold secrets, is asked about first.
func (m *model) onCommitReview(msg commitReviewMsg) tea.Cmd {
	if msg.typed != "" && !msg.prop.warned() {
		return m.commitStaged(msg.prop, msg.typed, false)
	}
	message := msg.typed
	if message == "" {
		message = msg.prop.Message
	}
	level := "info"
	if msg.prop.warned() {
		level = "warn"
	}
	m.tr.AddNotice(level, commitSummary(msg.prop, message))
	if message == "" {
		m.editCommit(msg.prop, "")
		return m.commit()
	}
	cancel := func() tea.Cmd {
		if !msg.stagedAll {
			return nil
		}
		return m.call("commit", func(ctx context.Context) error { return m.client.StageAll(ctx, true) })
	}
	m.quick = newQuickPicker(i18n.M.CommitTitle, commitChoices(msg.prop.warned()), func(it chooseItem) tea.Cmd {
		switch it.ID {
		case "commit", "push":
			return m.commitStaged(msg.prop, message, it.ID == "push")
		case "edit":
			m.editCommit(msg.prop, message)
			return nil
		}
		return cancel()
	})
	m.quick.cancelCmd = cancel
	return m.commit()
}

// commitChoices starts the cursor on Commit, or on Cancel where the set may hold
// secrets, so Enter alone never records one.
func commitChoices(warned bool) []chooseItem {
	commit := chooseItem{ID: "commit", Label: i18n.M.CommitYes, Desc: i18n.M.CommitYesHint}
	push := chooseItem{ID: "push", Label: i18n.M.CommitPush, Desc: i18n.M.CommitPushHint}
	edit := chooseItem{ID: "edit", Label: i18n.M.CommitEdit}
	stop := chooseItem{ID: "cancel", Label: i18n.M.CommitCancel}
	if warned {
		commit.Label = i18n.M.CommitAnyway
		return []chooseItem{stop, edit, commit}
	}
	return []chooseItem{commit, push, edit, stop}
}

func commitSummary(p CommitProposal, message string) string {
	lines := []string{fmt.Sprintf(i18n.M.CommitFilesFmt, len(p.Files))}
	for i, f := range p.Files {
		if i == commitFilesShown {
			lines = append(lines, "  "+fmt.Sprintf(i18n.M.CommitMoreFmt, len(p.Files)-i))
			break
		}
		lines = append(lines, "  "+f.Status+" "+textutil.StripHiddenControls(f.Path))
	}
	if files := p.sensitive(); len(files) > 0 {
		lines = append(lines, fmt.Sprintf(i18n.M.CommitSecretFmt, strings.Join(files, ", ")))
	}
	if p.ContentSecrets {
		lines = append(lines, i18n.M.CommitSecretContent)
	}
	if message == "" {
		message = i18n.M.CommitNoDraft
	}
	return strings.Join(append(lines, "", "  "+strings.ReplaceAll(message, "\n", "\n  ")), "\n")
}

// editCommit puts the message in the composer as the /commit that will record
// it, still bound to the set that was reviewed.
func (m *model) editCommit(p CommitProposal, message string) {
	m.commitEdit = &p
	m.shell = false
	m.composer.SetValue("/commit " + message)
}

func (m *model) commitStaged(p CommitProposal, message string, push bool) tea.Cmd {
	return func() tea.Msg {
		hash, subject, err := m.client.Commit(m.ctx, message, p.Fingerprint, p.warned())
		if err != nil {
			return commitFailure(err)
		}
		return committedMsg{hash: hash, subject: subject, push: push}
	}
}

func (m *model) onCommitted(msg committedMsg) tea.Cmd {
	text := fmt.Sprintf(i18n.M.CommitDoneFmt, msg.hash[:min(len(msg.hash), 8)], msg.subject)
	next := tea.Cmd(m.readPush)
	if !msg.push {
		text, next = text+"\n  "+i18n.M.CommitNextPush, nil
	}
	m.tr.AddNotice("info", text)
	return tea.Batch(m.commit(), m.fetchMeters(), next)
}

// commitFailure speaks from the kernel's refusal code, never from its sentence.
func commitFailure(err error) slashDoneMsg {
	switch Code(err) {
	case "commit.no_repository":
		return slashDoneMsg{level: "warn", text: i18n.M.CommitNoRepo}
	case "commit.nothing_staged":
		return slashDoneMsg{level: "info", text: i18n.M.CommitClean}
	case "commit.staged_changed":
		return slashDoneMsg{level: "warn", text: i18n.M.CommitMoved}
	case "commit.identity_missing":
		return slashDoneMsg{level: "warn", text: i18n.M.CommitNoIdentity}
	}
	return slashDoneMsg{level: "error", text: fmt.Sprintf(i18n.M.CommitFailedFmt, err.Error())}
}

// onGitMsg takes the answers of /commit and /push.
func (m *model) onGitMsg(msg tea.Msg) (tea.Cmd, bool) {
	switch msg := msg.(type) {
	case commitUnstagedMsg:
		return m.onCommitUnstaged(msg), true
	case commitReviewMsg:
		return m.onCommitReview(msg), true
	case committedMsg:
		return m.onCommitted(msg), true
	case pushPlanMsg:
		return m.onPushPlan(msg), true
	case pushFirstMsg:
		return m.onPushFirst(msg), true
	case pushedMsg:
		return m.onPushed(msg), true
	}
	return nil, false
}
