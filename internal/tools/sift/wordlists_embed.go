package sift

import _ "embed"

// Compact built-in wordlists for ffuf_fuzz. Each is a deliberately small,
// hand-curated starter set; pass a workspace wordlist for a larger sweep.
var (
	//go:embed wordlists/paths.txt
	wordlistPaths string
	//go:embed wordlists/api.txt
	wordlistAPI string
	//go:embed wordlists/params.txt
	wordlistParams string
	//go:embed wordlists/subdomains.txt
	wordlistSubdomains string
)

var builtinWordlists = map[string]string{
	"paths":      wordlistPaths,
	"api":        wordlistAPI,
	"params":     wordlistParams,
	"subdomains": wordlistSubdomains,
}

func builtinWordlist(name string) (string, bool) {
	w, ok := builtinWordlists[name]
	return w, ok
}
