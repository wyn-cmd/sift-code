package sift

import "strings"

// ErrSqliRejected is ErrScanRejected under sqli_check's name.
var ErrSqliRejected = ErrScanRejected

// sqliRequest is the host & sensitive values read from a workspace request file.
// The raw file is never returned to the model.
type sqliRequest struct {
	host    string
	secrets []string
}

func parseSqliRequest(raw []byte) (sqliRequest, error) {
	req, err := parseHTTPRequestFile(raw)
	if err != nil {
		return sqliRequest{}, err
	}
	req.addSecretHeaders(sqliSensitiveHeader)
	req.addSecretBody()
	req.sortSecrets()
	return sqliRequest{host: req.host, secrets: req.secrets}, nil
}

func sqliSensitiveHeader(name string) bool {
	if name == "cookie" || name == "authorization" || name == "proxy-authorization" {
		return true
	}
	for _, word := range []string{"auth", "cookie", "token", "key", "secret", "session", "pass"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}
