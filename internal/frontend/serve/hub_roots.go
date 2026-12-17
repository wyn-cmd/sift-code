package serve

import (
	"strings"

	"reasonix/internal/base/workspaceid"
	"reasonix/internal/state/sessionstore"
)

const codeWorkspaceMissing = "workspace.folder_missing"

// rootRef is one sidebar folder and whether the user ever chose it.
type rootRef struct {
	dir        string
	remembered bool
}

// roots returns the sidebar's folders: everything remembered, plus whatever a
// pane is driving, so an open workspace can never be missing from the tree.
func (h *Hub) roots() []rootRef {
	paths := Workspaces()
	saved := map[string]bool{}
	for _, dir := range paths {
		if dir = strings.TrimSpace(dir); dir != "" {
			saved[dir] = true
		}
	}
	seen := map[string]bool{}
	var out []rootRef
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" || seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, rootRef{dir: dir, remembered: saved[dir]})
	}
	for _, dir := range paths {
		add(dir)
	}
	for _, rt := range h.Runtimes() {
		add(rt.Server.Controller().WorkspaceRoot())
	}
	return out
}

// sameFolder says whether two spellings name one directory. The remembered
// folders and a pane's own root are written by different code, and on Windows a
// folder has several spellings (case, slash direction, a trailing separator, an
// 8.3 short name), so string equality splits one folder into two.
func sameFolder(a, b string) bool {
	if a == b {
		return true
	}
	fa := workspaceid.PathFingerprint(a)
	return fa != "" && fa == workspaceid.PathFingerprint(b)
}

// workspaceRootForSession recovers which folder a transcript belongs to from
// its own sidecar, for an open request that names a session but no root.
func workspaceRootForSession(path string) string {
	meta, ok, err := sessionstore.LoadBranchMeta(strings.TrimSpace(path))
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(meta.WorkspaceRoot)
}
