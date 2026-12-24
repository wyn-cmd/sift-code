package tui

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	tea "charm.land/bubbletea/v2"

	"reasonix/internal/base/i18n"
)

// PushPlan is what a push would send and where, as the kernel previews it. It
// goes back whole: a repository that no longer matches it is refused.
type PushPlan struct {
	Remote         string `json:"remote"`
	Branch         string `json:"branch"`
	UpstreamBranch string `json:"upstreamBranch"`
	Scheme         string `json:"scheme"`
	Host           string `json:"host"`
	URL            string `json:"url"`
	Head           string `json:"head"`
	Ahead          int    `json:"ahead"`
	Behind         int    `json:"behind"`
}

func (c *Client) PushPreview(ctx context.Context) (PushPlan, error) {
	var out PushPlan
	err := c.do(ctx, http.MethodGet, "/git/push", nil, &out)
	return out, err
}

func (c *Client) Push(ctx context.Context, plan PushPlan) error {
	return c.do(ctx, http.MethodPost, "/git/push", map[string]any{"plan": plan}, nil)
}

type (
	pushPlanMsg  struct{ plan PushPlan }
	pushFirstMsg struct{ branch string }
	pushedMsg    struct{ plan PushPlan }
)

// readPush previews the push; nothing reaches the remote until it is confirmed.
func (m *model) readPush() tea.Msg {
	plan, err := m.client.PushPreview(m.ctx)
	if Code(err) == "push.no_upstream" {
		git, _ := m.client.WorkspaceGit(m.ctx)
		return pushFirstMsg{branch: git.Branch}
	}
	if err != nil {
		return pushFailure(err)
	}
	if plan.Ahead == 0 {
		return slashDoneMsg{level: "info", text: i18n.M.PushNothing}
	}
	return pushPlanMsg{plan: plan}
}

func (m *model) onPushPlan(msg pushPlanMsg) tea.Cmd {
	p := msg.plan
	if p.Behind > 0 {
		m.tr.AddNotice("warn", fmt.Sprintf(i18n.M.PushBehindFmt, p.Behind))
	}
	title := fmt.Sprintf(i18n.M.PushTitleFmt, p.Ahead, p.Branch, p.Remote+"/"+p.UpstreamBranch, p.Host)
	m.quick = newQuickPicker(title, []chooseItem{
		{ID: "push", Label: i18n.M.PushYes, Desc: p.URL},
		{ID: "cancel", Label: i18n.M.CommitCancel},
	}, func(it chooseItem) tea.Cmd {
		if it.ID != "push" {
			return nil
		}
		return func() tea.Msg {
			if err := m.client.Push(m.ctx, p); err != nil {
				return pushFailure(err)
			}
			return pushedMsg{plan: p}
		}
	})
	return m.commit()
}

// plainBranch is a branch name a shell reads as one literal word. Git allows
// names such as "a;b" and "$(x)", and those are never put in a command.
var plainBranch = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)

// onPushFirst offers the first push of a branch as a command to run: the kernel
// pushes only where an upstream is already recorded.
func (m *model) onPushFirst(msg pushFirstMsg) tea.Cmd {
	if !plainBranch.MatchString(msg.branch) || m.composer.Value() != "" {
		m.tr.AddNotice("info", i18n.M.PushFirstManual)
		return m.commit()
	}
	m.shell = true
	m.composer.SetValue("git push -u origin " + msg.branch)
	m.tr.AddNotice("info", i18n.M.PushFirst)
	return m.commit()
}

func (m *model) onPushed(msg pushedMsg) tea.Cmd {
	p := msg.plan
	m.tr.AddNotice("info", fmt.Sprintf(i18n.M.PushDoneFmt, p.Branch, p.Remote+"/"+p.UpstreamBranch))
	return tea.Batch(m.commit(), m.fetchMeters())
}

// pushFailure speaks from the kernel's refusal code, never from its sentence.
func pushFailure(err error) slashDoneMsg {
	known := map[string]string{
		"commit.no_repository":     i18n.M.CommitNoRepo,
		"push.detached_head":       i18n.M.PushDetached,
		"push.nothing_to_push":     i18n.M.PushNothing,
		"push.rejected":            i18n.M.PushRejected,
		"push.auth_required":       i18n.M.PushAuth,
		"push.plan_changed":        i18n.M.PushMoved,
		"push.workspace_untrusted": i18n.M.PushUntrusted,
	}
	if text, ok := known[Code(err)]; ok {
		return slashDoneMsg{level: "warn", text: text}
	}
	return slashDoneMsg{level: "error", text: fmt.Sprintf(i18n.M.PushFailedFmt, err.Error())}
}
