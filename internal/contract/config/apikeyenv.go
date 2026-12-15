// apikeyenv.go — where a provider's key is stored, derived from its name.
package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	privateSlotPrefix = "REASONIX_CONNECTION_"
	privateSlotSuffix = "_KEY"
	privateSlotIDHex  = 32
)

// ErrInvalidCredentialKey is refused when a slot name is not one an environment
// variable may carry. Callers tell it apart to say which field the person has
// to change: the name a slot is derived from, never the key they pasted.
var ErrInvalidCredentialKey = errors.New("credential slot name is not a usable environment variable")

func fnv1a32Hex(s string) string {
	hash := uint32(0x811c9dc5)
	for _, unit := range utf16.Encode([]rune(strings.TrimSpace(s))) {
		hash ^= uint32(unit)
		hash *= 0x01000193
	}
	return fmt.Sprintf("%08x", hash)
}
