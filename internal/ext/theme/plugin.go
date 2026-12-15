package theme

// A pack an enabled plugin package contributes is read in place from the
// plugin's root, never copied into the user's library. Its id names the plugin
// and the pack's directory, so it can shadow neither a shipped nor a user pack,
// and it goes away with the plugin rather than lingering after an uninstall.
const pluginPrefix = "plugin:"
