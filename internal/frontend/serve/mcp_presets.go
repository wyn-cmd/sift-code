package serve

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"reasonix/internal/ext/mcpsetup"
	"reasonix/internal/ext/plugin"
	"reasonix/internal/session/control"
)

// mcpPresets lists the declared presets as drafts the add flow can review. What
// is shown is what installs: install resolves the preset again by name.
func (s *Server) mcpPresets(w http.ResponseWriter, _ *http.Request) {
	names := mcpsetup.PresetNames()
	out := make([]draftServer, 0, len(names))
	for _, n := range names {
		p, err := mcpsetup.LookupPreset(n)
		if err != nil {
			continue
		}
		d := draftOf(p.Entry)
		d.Preset, d.Summary, d.ReadOnly = p.Name, p.Summary, p.Entry.ReadOnly
		d.MissingEnv = p.MissingEnv(os.LookupEnv)
		out = append(out, d)
	}
	writeJSON(w, map[string]any{"presets": out})
}

// installMCPPreset installs the kernel's declaration of preset; the request
// only names it, so a caller cannot drop read_only or the version pin.
func (s *Server) installMCPPreset(w http.ResponseWriter, preset, name string, scope control.MCPScope) {
	p, err := mcpsetup.LookupPreset(preset)
	if err != nil {
		saveFailed(w, http.StatusBadRequest, "mcp.unknown_preset", err)
		return
	}
	if name != "" {
		p.Entry.Name = name
	}
	if missing := p.MissingEnv(os.LookupEnv); len(missing) > 0 {
		writeJSON(w, plugin.InstallResultForError(p.Entry.Name,
			fmt.Errorf("%w: set %s in the environment sift-code runs in", mcpsetup.ErrPresetEnvMissing, strings.Join(missing, " and "))))
		return
	}
	result, err := s.ctl().InstallMCPServer(p.Entry, scope)
	if err != nil {
		saveFailed(w, http.StatusInternalServerError, "mcp.install_failed", err)
		return
	}
	writeJSON(w, result)
}
