package boot

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/tool"
	"reasonix/internal/ext/extension"
	"reasonix/internal/ext/skill"
	"reasonix/internal/session/control"
	"reasonix/internal/state/agentpreset"
)

func (b *builder) prepareComposition() error {
	if b.opts.Composition == nil && b.opts.AgentComposition == "" {
		return nil
	}
	if b.opts.Composition != nil {
		if err := agentpreset.New(b.roots.Home(), b.root).VerifyBinding(b.opts.Composition); err != nil {
			return err
		}
		b.opts.Composition = agentcomposition.Clone(b.opts.Composition)
	} else {
		store := agentpreset.New(b.roots.Home(), b.root)
		id := b.opts.AgentComposition
		if id == "default" {
			var err error
			id, err = store.Default()
			if err != nil {
				return err
			}
		}
		if id == "builtin:general" {
			return nil
		}
		v, err := store.Get(id)
		if err != nil {
			return err
		}
		b.opts.Composition = b.compositionBinding(v, b.root)
	}
	binding := b.opts.Composition
	if binding.Workspace != "" && binding.Workspace != b.root {
		return fmt.Errorf("%w: workspace changed", agentcomposition.ErrUnavailable)
	}
	p := binding.Resolved.Persona
	suffix := p.Suffix
	if idx := siftDeferredToolIndexSuffix(binding.Version.Definition.ID, binding.Resolved.Tools); idx != "" {
		if strings.TrimSpace(suffix) != "" {
			suffix = strings.TrimRight(suffix, "\n") + "\n\n" + idx
		} else {
			suffix = idx
		}
	}
	b.cfg.Agent.Persona = config.PersonaConfig{Prefix: p.Prefix, Suffix: suffix, IncludeRuntimeContext: &p.IncludeRuntimeContext}
	// Independent MCP connections keep mutable server state out of sibling sessions.
	b.opts.SharedHost = nil
	if binding.Live() {
		return b.prepareLiveComposition()
	}
	return b.prepareCompositionMCP()
}

func compositionAdmits(d agentcomposition.Definition) func(tool.Tool) bool {
	return func(t tool.Tool) bool {
		if m, ok := t.(tool.MCPMetadata); ok {
			return member(d.MCP, m.MCPServerName())
		}
		if e, ok := t.(interface{ ExtensionPackageName() string }); ok {
			return member(d.Extensions, e.ExtensionPackageName())
		}
		if d.Tools.Mode == agentcomposition.Inherit || tool.ReachOf(t) == tool.ReachHostControl {
			return true
		}
		if agentcomposition.IsSiftBuiltin(d.ID) && t.Name() == "use_capability" {
			return true
		}
		if member(d.Tools, t.Name()) {
			return true
		}
		return false
	}
}

// siftCompositionDirectTools lists the high-frequency signature tools kept
// directly in req.Tools for each sift composition alongside the shared core
// tools. Every other admitted tool stays registered and callable via
// use_capability (target="tool:<name>"), keeping req.Tools static and compact
// for DeepSeek prefix-cache efficiency without reducing tool capability.
var siftCompositionDirectTools = map[string][]string{
	agentcomposition.BuiltinSecTriage: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"secret_scan", "log_triage", "config_audit", "engagement_log",
	},
	agentcomposition.BuiltinNetDiag: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"net_calc", "net_config_lint", "pcap_inspect",
	},
	agentcomposition.BuiltinSecActive: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"nmap_scan", "nuclei_scan", "sqli_check", "engagement_request", "engagement_log",
	},
	agentcomposition.BuiltinWebPentest: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"web_crawl", "mitm_proxy", "jwt_inspect", "engagement_request", "engagement_log",
	},
	agentcomposition.BuiltinNetChange: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"nornir_get", "nornir_change", "batfish_query", "net_config_lint",
	},
	agentcomposition.BuiltinOperator: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"nmap_scan", "nuclei_scan", "sqli_check", "secret_scan", "engagement_request", "engagement_log",
	},
	agentcomposition.BuiltinBlackBox: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"blackbox_web", "secret_scan", "engagement_log",
	},
	agentcomposition.BuiltinOSINT: {
		"grep", "glob", "ls", "spawn_agents", "read_subagent_result",
		"osint_lookup", "osint_board", "media_metadata", "engagement_request", "engagement_log",
	},
}

// siftDeferredProviderTools narrows a large sift composition's provider-visible
// tool schema list to core + host-control + signature tools + use_capability.
// Returns (visible, deferredNames, true) when applied.
func siftDeferredProviderTools(id string, reg *tool.Registry, sel agentcomposition.Selection, goalTurnsUnreachable bool) ([]string, []string, bool) {
	if !agentcomposition.IsSiftBuiltin(id) || reg == nil {
		return nil, nil, false
	}
	if _, ok := reg.Get("use_capability"); !ok {
		return nil, nil, false
	}
	direct := map[string]bool{"use_capability": true}
	for _, name := range UnifiedProviderToolNames() {
		direct[name] = true
	}
	for _, name := range siftCompositionDirectTools[id] {
		direct[name] = true
	}
	all := liveSelectedProviderTools(reg, sel, goalTurnsUnreachable)
	var visible, deferred []string
	for _, name := range all {
		if direct[name] {
			visible = append(visible, name)
		} else {
			deferred = append(deferred, name)
		}
	}
	if len(deferred) == 0 {
		return all, nil, false
	}
	slices.Sort(deferred)
	return visible, deferred, true
}

// siftDeferredToolIndexSuffix builds a static, deterministic, cache-stable
// index of deferred sift tools for the system prompt suffix so the model knows
// every available tool name without shipping 30-60 full JSON schemas per turn.
func siftDeferredToolIndexSuffix(id string, sel agentcomposition.Selection) string {
	if !agentcomposition.IsSiftBuiltin(id) || sel.Mode != agentcomposition.Select {
		return ""
	}
	direct := map[string]bool{"use_capability": true}
	for _, name := range UnifiedProviderToolNames() {
		direct[name] = true
	}
	for _, name := range siftCompositionDirectTools[id] {
		direct[name] = true
	}
	var names []string
	for _, m := range sel.Members {
		if !direct[m.ID] {
			names = append(names, m.ID)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return "Additional specialized tools in this mode are available via use_capability (target=\"tool:<name>\", action=\"describe\" or \"call\"): " + strings.Join(names, ", ") + "."
}

func liveSelectedProviderTools(reg *tool.Registry, sel agentcomposition.Selection, goalTurnsUnreachable bool) []string {
	var unreachable map[string]bool
	if goalTurnsUnreachable {
		unreachable = map[string]bool{}
		for _, name := range GoalOnlyToolNames() {
			unreachable[name] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range reg.Schemas() {
		seen[s.Name] = true
		out = append(out, s.Name)
	}
	for _, m := range sel.Members {
		if seen[m.ID] || unreachable[m.ID] {
			continue
		}
		if _, ok := reg.Get(m.ID); ok {
			seen[m.ID] = true
			out = append(out, m.ID)
		}
	}
	return out
}

func member(s agentcomposition.Selection, id string) bool {
	if s.Mode == agentcomposition.Inherit {
		return true
	}
	return slices.ContainsFunc(s.Members, func(m agentcomposition.Module) bool { return m.ID == id })
}

func resource[T any](binding *agentcomposition.Binding, kind string) ([]T, error) {
	out := []T{}
	for _, r := range binding.Resources {
		if r.Kind != kind {
			continue
		}
		var v T
		if err := json.Unmarshal(r.Data, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func keepResource(binding *agentcomposition.Binding, kind, id string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	binding.Resources = append(binding.Resources, agentcomposition.Resource{Kind: kind, ID: id, Data: b})
	total := 0
	for _, r := range binding.Resources {
		total += len(r.Data)
	}
	if total > 128<<20 {
		return agentcomposition.Unavailable(id, "Retained resources exceed the session limit.")
	}
	return nil
}

func (b *builder) bindCompositionSkills() error {
	binding := b.opts.Composition
	if binding == nil {
		return nil
	}
	if binding.Live() {
		b.prompt.skillStore.ConfigureDiscoverySource(b.liveSkillSource())
		b.prompt.skillStore.Restrict(func(sk skill.Skill) bool {
			return binding.Resolved.Skills.Allows(sk.SlashName()) && (sk.Plugin == "" || compositionAllowsPlugin(binding, sk.Plugin))
		})
		b.prompt.skills = b.prompt.skillStore.List()
		if binding.SystemPrompt != "" {
			b.prompt.prompt = binding.SystemPrompt
		}
		return nil
	}
	var skills []skill.Skill
	if binding.Digest != "" {
		var err error
		skills, err = resource[skill.Skill](binding, "skill")
		if err != nil {
			return err
		}
		if err := b.restoreSkills(skills); err != nil {
			return err
		}
		if binding.SystemPrompt != "" {
			b.prompt.prompt = binding.SystemPrompt
		}
	} else {
		skills = []skill.Skill{}
		for _, sk := range b.prompt.skillStore.CompositionSkills() {
			if !member(binding.Resolved.Skills, sk.SlashName()) || sk.Plugin != "" && !compositionAllowsPlugin(binding, sk.Plugin) {
				continue
			}
			var err error
			sk, err = b.retainSkill(sk)
			if err != nil {
				return compositionResourceError("skill", sk.SlashName(), err)
			}
			if err := keepResource(binding, "skill", sk.SlashName(), sk); err != nil {
				return err
			}
			skills = append(skills, sk)
		}
		if err := verifySelected("skills", binding.Resolved.Skills, skills, func(s skill.Skill) string { return s.SlashName() }); err != nil {
			return err
		}
		binding.Resolved.Skills = selectionOf(skills, func(s skill.Skill) string { return s.SlashName() })
	}
	b.prompt.skillStore = b.prompt.skillStore.Freeze(skills)
	if err := b.prompt.skillStore.ValidateSnapshot(); err != nil {
		return fmt.Errorf("%w: %w", agentcomposition.ErrUnavailable, err)
	}
	b.prompt.skills = b.prompt.skillStore.List()
	return nil
}

func selectionOf[T any](items []T, id func(T) string) agentcomposition.Selection {
	s := agentcomposition.Selection{Mode: agentcomposition.Select, Members: []agentcomposition.Module{}}
	for _, item := range items {
		s.Members = append(s.Members, agentcomposition.Module{ID: id(item)})
	}
	return s
}

func verifySelected[T any](kind string, s agentcomposition.Selection, items []T, id func(T) string) error {
	if s.Mode == agentcomposition.Inherit {
		return nil
	}
	for _, m := range s.Members {
		if kind == "tools" && m.Optional {
			continue
		}
		if !slices.ContainsFunc(items, func(v T) bool { return id(v) == m.ID }) {
			return agentcomposition.Unavailable(kind+":"+m.ID, "Required module is unavailable or was revoked.")
		}
	}
	return nil
}

func (b *builder) finishComposition(ctrl *control.Controller, snap *extension.RuntimeSnapshot) error {
	binding := b.opts.Composition
	if binding == nil {
		return nil
	}
	if snap == nil {
		return fmt.Errorf("%w: runtime snapshot missing", agentcomposition.ErrUnavailable)
	}
	if diagnostics := snap.Diagnostics(); len(diagnostics) > 0 && !binding.Live() {
		return agentcomposition.Unavailable("assembly", strings.Join(diagnostics, "; "))
	}
	if binding.Digest != "" {
		if binding.ToolSchemaDigest != agentcomposition.Digest(b.tools.reg.Schemas()) {
			if err := verifySelected("tools", binding.Resolved.Tools, b.tools.reg.AllNames(), func(v string) string { return v }); err != nil {
				return err
			}
			report(b.opts.Sink, event.Event{Level: event.LevelInfo, Code: event.NoticeCodeCompositionToolsChanged,
				Text: "A built-in tool changed after this conversation started. It continues with the tools it recorded; the first reply may take longer while the model provider's cache is rebuilt."})
		}
	} else {
		if err := verifySelected("tools", binding.Resolved.Tools, b.tools.reg.AllNames(), func(v string) string { return v }); err != nil {
			return err
		}
		if !binding.Live() {
			binding.Resolved.Tools = selectionOf(b.tools.reg.AllNames(), func(v string) string { return v })
		}
		binding.SystemPrompt = snap.SystemPrompt()
		binding.ToolSchemaDigest = agentcomposition.Digest(b.tools.reg.Schemas())
		binding.ToolSurface = []string{}
		for _, schema := range b.tools.reg.Schemas() {
			binding.ToolSurface = append(binding.ToolSurface, schema.Name)
		}
		binding.Seal()
		if err := agentpreset.New(b.roots.Home(), b.root).RetainBinding(binding); err != nil {
			return err
		}
	}
	ctrl.BindComposition(binding)
	if !binding.Live() {
		ctrl.ConfigureCompositionValidation(func() error { return b.validateCompositionAvailability() })
	} else {
		ctrl.ConfigureCompositionValidation(func() error { return b.ext.mgr.ValidateLiveStartup() })
	}
	b.tools.reg.Restrict(func(t tool.Tool) bool {
		if !binding.Live() && tool.ReachOf(t) != tool.ReachHostControl && !member(binding.Resolved.Tools, t.Name()) {
			return false
		}
		if !compositionAdmits(binding.Resolved)(t) {
			return false
		}
		return b.opts.Observe == nil || observeAdmits(b.opts.Observe.Tools)(t)
	})
	if !binding.Live() && b.tools.caps != nil && b.tools.caps.runtime != nil {
		b.tools.caps.runtime.FreezeComposition()
	}
	return nil
}
