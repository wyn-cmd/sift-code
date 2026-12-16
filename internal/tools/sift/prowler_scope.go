package sift

import (
	"fmt"
	"strings"
)

// NormalizeCloudScopeEntry checks one [sift.cloud] scope entry, a 12-digit AWS account id
// with or without its "aws:" prefix, & returns it as "aws:<id>".
func NormalizeCloudScopeEntry(raw string) (string, error) {
	id := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), cloudScopePrefix)
	if !cloudAccountRe.MatchString(id) {
		return "", fmt.Errorf("%w: %q is not a 12-digit AWS account id", ErrCloudArgRejected, raw)
	}
	return cloudScopePrefix + id, nil
}
