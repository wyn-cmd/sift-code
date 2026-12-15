package config

// Continuation is how an endpoint carries a turn's context into the next one.
// The zero value defers to the provider's own vendor detection, which is what
// an entry nobody has characterised must keep doing.
type Continuation string

const (
	// ContinuationAuto leaves the answer to vendor detection.
	ContinuationAuto Continuation = ""
	// ContinuationStateful sends a reference to the previous response and only
	// the new turn, which is what keeps a prefix cache warm.
	ContinuationStateful Continuation = "stateful"
	// ContinuationStateless replays the whole history every turn. Relays that
	// answer the Responses protocol without implementing its stored state need
	// this, and they reject the reference rather than ignoring it.
	ContinuationStateless Continuation = "stateless"
)
