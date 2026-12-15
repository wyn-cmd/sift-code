package serve

import (
	"os"

	"reasonix/internal/platform/openwith"
)

// Seams, so the contract can be tested without starting a program.
var (
	openWithList = func(forbidden []string) []openwith.Status { return openwith.List(os.Getenv, forbidden) }
	openWithOpen = func(id, dir string, forbidden []string) (string, error) {
		return openwith.Open(os.Getenv, id, dir, forbidden)
	}
)
