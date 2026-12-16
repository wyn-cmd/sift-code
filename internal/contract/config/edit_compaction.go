// edit_compaction.go — the two bounds that decide when a session folds. They
// are set independently and only the lower one fires, so they are edited in one
// place rather than beside unrelated settings.
package config

import (
	"errors"
	"fmt"
)

const (
	CompactRatioMin = 0.0
	CompactRatioMax = 1.0
)

var (
	ErrCompactRatioRange  = errors.New("compact ratio outside the open window fraction range")
	ErrCompactModeInvalid = errors.New("compact mode must be fixed or auto")
)

func ValidateCompactRatio(ratio float64) error {
	if !(ratio > CompactRatioMin && ratio < CompactRatioMax) {
		return fmt.Errorf("%w: %v must be above %g and below %g", ErrCompactRatioRange, ratio, CompactRatioMin, CompactRatioMax)
	}
	return nil
}

// SetCompactRatio updates the sole automatic compaction threshold. 0.90 is the
// default for context quality; 0.70 is a compromise; 0.50 is recommended for
// saving when earlier context loss is acceptable.
func (c *Config) SetCompactRatio(ratio float64) error {
	if err := ValidateCompactRatio(ratio); err != nil {
		return err
	}
	c.Agent.CompactRatio = ratio
	return nil
}
