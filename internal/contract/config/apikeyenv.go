// apikeyenv.go — where a provider's key is stored, derived from its name.
package config

import "errors"

// ErrInvalidCredentialKey is refused when a slot name is not one an environment
// variable may carry. Callers tell it apart to say which field the person has
// to change: the name a slot is derived from, never the key they pasted.
var ErrInvalidCredentialKey = errors.New("credential slot name is not a usable environment variable")
