package acp

func activeScanSessionName(target string) string {
	return "Allow scanning " + target + " for this session"
}

// persistableOptions is the choice set for an approval whose answer the host can
// also write down: once, this session, and, where persist says so, for good.
func persistableOptions(sessionName, persistName string, persist bool) []PermissionOption {
	options := []PermissionOption{
		{OptionID: string(OptAllowOnce), Name: "Allow", Kind: OptAllowOnce},
		{OptionID: string(OptAllowAlways), Name: sessionName, Kind: OptAllowAlways},
	}
	if persist {
		options = append(options, PermissionOption{OptionID: string(optAllowPersist), Name: persistName, Kind: OptAllowAlways})
	}
	return append(options, PermissionOption{OptionID: string(OptRejectOnce), Name: "Reject", Kind: OptRejectOnce})
}
