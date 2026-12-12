package control

import (
	"fmt"
	"strings"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/agentpreset"
)

// presetNotice answers /preset and its /work-mode and /profile aliases: no
// argument shows the role setting, a canonical name sets it for the session.
func (c *Controller) presetNotice(fields []string) {
	if fields[0] != "/preset" {
		c.notice(i18n.M.WorkModeDeprecatedNotice)
	}
	if len(fields) == 1 {
		c.notice(fmt.Sprintf(i18n.M.PresetCurrentFmt, agentpreset.Normalize(c.AgentPreset()), i18n.M.WorkModeUsage))
		return
	}
	if len(fields) > 2 || !agentpreset.IsValid(fields[1]) {
		c.notice(i18n.M.WorkModeUsage)
		return
	}
	c.SetAgentPreset(strings.ToLower(fields[1]))
	c.notice(fmt.Sprintf(i18n.M.PresetSetFmt, agentpreset.Normalize(fields[1])))
}
