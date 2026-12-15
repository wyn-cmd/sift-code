package traystate

import (
	"reasonix/internal/contract/event"
)

func emit(sink event.Sink, kinds ...event.Kind) {
	for _, k := range kinds {
		sink.Emit(event.Event{Kind: k})
	}
}
