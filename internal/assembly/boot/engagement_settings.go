package boot

import (
	"slices"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// EngagementSettingsFrom is what the scanners read of the user's [sift.engagement] record, so a
// scan & the command line that reports on it see the same settings.
func EngagementSettingsFrom(e config.EngagementConfig) sift.EngagementSettings {
	return sift.EngagementSettings{Name: e.Name, Client: e.Client, Reference: e.Reference, AuthorisedBy: e.AuthorisedBy,
		Tester: e.Tester, WindowStart: e.WindowStart, WindowEnd: e.WindowEnd, ReportTemplate: e.ReportTemplate,
		ReportColour: e.ReportColour, ReportFont: e.ReportFont, ReportLogo: e.ReportLogo, ReportSections: e.ReportSections,
		SelfOwned: e.SelfOwned, Scope: slices.Clone(e.Scope), MaxPerTarget: e.MaxPerTarget}
}
