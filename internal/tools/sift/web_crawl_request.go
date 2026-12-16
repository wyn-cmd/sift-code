package sift

// ErrWebCrawlRequestRejected is ErrScanRejected under web_crawl's request_file name.
var ErrWebCrawlRequestRejected = ErrScanRejected

// webCrawlRequest is the host, auth values & sensitive values read from a workspace request file.
type webCrawlRequest struct {
	host    string
	cookie  string
	auth    string
	secrets []string
}

func parseWebCrawlRequest(raw []byte) (webCrawlRequest, error) {
	req, err := parseHTTPRequestFile(raw)
	if err != nil {
		return webCrawlRequest{}, err
	}
	req.addSecretHeaders(func(name string) bool { return name == "cookie" || name == "authorization" })
	req.sortSecrets()
	return webCrawlRequest{
		host:    req.host,
		cookie:  req.header("cookie"),
		auth:    req.header("authorization"),
		secrets: req.secrets,
	}, nil
}
