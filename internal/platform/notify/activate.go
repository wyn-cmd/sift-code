package notify

// allowForeground is the platform's hook for passing on the right to take the
// foreground, which a click grants to this process and not to the shell.
var allowForeground = func() {}

// activated is the platform sender's way of reporting a click.
func activated() { allowForeground() }
