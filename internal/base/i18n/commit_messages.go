package i18n

// CommitMessages is what /commit and /push say; Messages embeds it.
type CommitMessages struct {
	CmdCommit           string
	CmdPush             string
	CommitBusy          string
	CommitClean         string
	CommitNoRepo        string
	CommitNoIdentity    string
	CommitMoved         string
	CommitFailedFmt     string
	CommitStageTitleFmt string
	CommitStageAll      string
	CommitTitle         string
	CommitYes           string
	CommitYesHint       string
	CommitAnyway        string
	CommitPush          string
	CommitPushHint      string
	CommitEdit          string
	CommitCancel        string
	CommitFilesFmt      string
	CommitMoreFmt       string
	CommitSecretFmt     string
	CommitSecretContent string
	CommitNoDraft       string
	CommitDoneFmt       string
	CommitNextPush      string
	PushTitleFmt        string
	PushYes             string
	PushBehindFmt       string
	PushDoneFmt         string
	PushNothing         string
	PushFirst           string
	PushFirstManual     string
	PushDetached        string
	PushRejected        string
	PushAuth            string
	PushMoved           string
	PushUntrusted       string
	PushFailedFmt       string
}
