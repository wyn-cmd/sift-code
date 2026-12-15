package boot

import "strings"

const testAuthorityKeys = "reference = \"TEST-1\"\nauthorised_by = \"Test Owner\"\n"

// withTestAuthority adds a recorded engagement authorisation to a user config body, which every active scan now requires.
func withTestAuthority(body string) string {
	const header = "[sift.engagement]\n"
	if strings.Contains(body, header) {
		return strings.Replace(body, header, header+testAuthorityKeys, 1)
	}
	return body + "\n" + header + testAuthorityKeys
}
