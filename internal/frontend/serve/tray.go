package serve

import (
	"reasonix/internal/frontend/traystate"
)

// TrayPrefs is what a window can be asked about its own status icon. Icon is
// what the setting asks for; Live is whether this launch has one, because a
// platform that gives an icon up once cannot be handed another. The two differ
// only until the next launch, and a panel showing both can say so.
type TrayPrefs struct {
	Icon        bool `json:"icon"`
	Live        bool `json:"live"`
	CloseToTray bool `json:"closeToTray"`
}

// TrayHost is what only a window can answer. The hub fills Jobs itself, from
// the panes it holds; everything else here is the window's own. A kernel with
// no window registers none of these routes, which is what a client with no
// icon reads as "there is no tray here".
type TrayHost interface {
	IconLive() bool
	TrayFold() traystate.State
	ApplyTrayPrefs(TrayPrefs)
}
