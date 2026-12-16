// Package httputil classifies incoming clients for HTTP response negotiation.
package httputil

import (
	"net/http"
	"strconv"
	"strings"
)

const cliUserAgentPrefix = "caslink-cli/"

var textBrowserMarkers = []string{
	"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf",
}

var httpToolMarkers = []string{
	"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
	"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
	"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
	"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
	"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/",
	"lwp-trivial/", "faraday", "dart/", "windowspowershell/",
	"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
}

// IsOurCLIClient reports whether the request comes from the caslink CLI.
func IsOurCLIClient(r *http.Request) bool {
	return r != nil && strings.HasPrefix(r.Header.Get("User-Agent"), cliUserAgentPrefix)
}

// IsTextBrowser reports whether the client is an interactive text browser.
func IsTextBrowser(r *http.Request) bool {
	if r == nil {
		return false
	}
	ua := strings.ToLower(strings.TrimSpace(r.UserAgent()))
	return containsMarker(ua, textBrowserMarkers)
}

// IsHTTPTool reports known non-interactive HTTP clients with a non-empty agent.
func IsHTTPTool(r *http.Request) bool {
	if r == nil {
		return false
	}
	ua := strings.ToLower(strings.TrimSpace(r.UserAgent()))
	return ua != "" && containsMarker(ua, httpToolMarkers)
}

// IsNonInteractiveClient reports only HTTP tools, not CLIs or text browsers.
func IsNonInteractiveClient(r *http.Request) bool {
	return IsHTTPTool(r) && !IsOurCLIClient(r) && !IsTextBrowser(r)
}

func containsMarker(value string, markers []string) bool {
	for _, marker := range markers {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

// AcceptsMediaType reports whether an exact media range has a positive q-value.
func AcceptsMediaType(header, mediaType string) bool {
	target := strings.ToLower(strings.TrimSpace(mediaType))
	if target == "" {
		return false
	}
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), target) {
			continue
		}
		quality := 1.0
		valid := true
		for _, parameter := range parts[1:] {
			name, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || parsed <= 0 || parsed > 1 {
				valid = false
				break
			}
			quality = parsed
		}
		if valid && quality > 0 {
			return true
		}
	}
	return false
}
