package httputil

import (
	"net/http"
	"testing"
)

func TestClientDetection(t *testing.T) {
	tests := []struct {
		name        string
		userAgent   string
		cli         bool
		textBrowser bool
		httpTool    bool
	}{
		{name: "missing agent"},
		{name: "empty agent", userAgent: ""},
		{name: "browser", userAgent: "Mozilla/5.0 Chrome/130.0"},
		{name: "CLI", userAgent: "caslink-cli/1.2.3", cli: true},
		{name: "Lynx", userAgent: "Lynx/2.9.0", textBrowser: true},
		{name: "w3m", userAgent: "w3m/0.5.3", textBrowser: true},
		{name: "Links", userAgent: "Links 2.29", textBrowser: true},
		{name: "ELinks", userAgent: "ELinks/0.16", textBrowser: true},
		{name: "Browsh", userAgent: "Browsh/1.8", textBrowser: true},
		{name: "Carbonyl", userAgent: "Carbonyl/0.1", textBrowser: true},
		{name: "NetSurf", userAgent: "NetSurf/3.11", textBrowser: true},
		{name: "curl", userAgent: "curl/8.7.1", httpTool: true},
		{name: "Python requests", userAgent: "python-requests/2.31.0", httpTool: true},
		{name: "Go client", userAgent: "Go-http-client/1.1", httpTool: true},
		{name: "Node fetch", userAgent: "node-fetch/3.3.2", httpTool: true},
		{name: "Postman", userAgent: "PostmanRuntime/7.36.0", httpTool: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := &http.Request{Header: make(http.Header)}
			if test.userAgent != "" {
				r.Header.Set("User-Agent", test.userAgent)
			}
			if got := IsOurCLIClient(r); got != test.cli {
				t.Errorf("IsOurCLIClient() = %v, want %v", got, test.cli)
			}
			if got := IsTextBrowser(r); got != test.textBrowser {
				t.Errorf("IsTextBrowser() = %v, want %v", got, test.textBrowser)
			}
			if got := IsHTTPTool(r); got != test.httpTool {
				t.Errorf("IsHTTPTool() = %v, want %v", got, test.httpTool)
			}
			if got := IsNonInteractiveClient(r); got != test.httpTool {
				t.Errorf("IsNonInteractiveClient() = %v, want %v", got, test.httpTool)
			}
		})
	}
}

func TestAcceptsMediaTypeMatchesExactRangeAndQuality(t *testing.T) {
	tests := []struct {
		header string
		target string
		want   bool
	}{
		{header: "application/json", target: "application/json", want: true},
		{header: "Application/JSON; charset=utf-8", target: "application/json", want: true},
		{header: "application/json;q=0.5", target: "application/json", want: true},
		{header: "application/json;q=0.5;q=0.8", target: "application/json"},
		{header: "application/json;q=0", target: "application/json"},
		{header: "application/json;q=bogus", target: "application/json"},
		{header: "application/jsonp", target: "application/json"},
		{header: "application/json-seq", target: "application/json"},
		{header: "*/*", target: "application/json"},
		{header: "text/html, application/json;q=0", target: "application/json"},
		{header: "application/json;q=0, application/json;q=0.2", target: "application/json", want: true},
	}
	for _, test := range tests {
		t.Run(test.header, func(t *testing.T) {
			if got := AcceptsMediaType(test.header, test.target); got != test.want {
				t.Errorf("AcceptsMediaType(%q, %q) = %v, want %v", test.header, test.target, got, test.want)
			}
		})
	}
}
