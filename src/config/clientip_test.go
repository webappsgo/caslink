package config

import (
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeClientIP(t *testing.T) {
	tests := map[string]string{
		"192.0.2.1":         "192.0.2.1",
		"192.0.2.1:8080":    "192.0.2.1",
		"::ffff:192.0.2.1":  "192.0.2.1",
		"[2001:DB8::1]:443": "2001:db8::1",
		"2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
		"fe80::1%eth0": "fe80::1",
		"not-an-ip":    "",
	}
	for input, want := range tests {
		if got := NormalizeClientIP(input); got != want {
			t.Errorf("NormalizeClientIP(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNormalizeProxyHeaderAcceptsAnyHTTPToken(t *testing.T) {
	for input, want := range map[string]string{
		"auto":         "auto",
		"x-client-ip":  "X-Client-Ip",
		"X-Proxy_Addr": "X-Proxy_addr",
	} {
		if got := NormalizeProxyHeader(input); got != want {
			t.Errorf("NormalizeProxyHeader(%q) = %q, want %q", input, got, want)
		}
	}
	if got := NormalizeProxyHeader(""); got != "auto" {
		t.Errorf("NormalizeProxyHeader(empty) = %q, want auto", got)
	}
	for _, input := range []string{"bad header", "header:value", strings.Repeat("a", 65)} {
		if got := NormalizeProxyHeader(input); got != "" {
			t.Errorf("NormalizeProxyHeader(%q) = %q, want empty", input, got)
		}
	}
}

func TestNormalizeTrustedProxyEntries(t *testing.T) {
	got, valid := NormalizeTrustedProxyEntries([]string{" 192.0.2.1 ", "192.0.2.0/24", "192.0.2.0/24", "2001:0db8::1"})
	if !valid {
		t.Fatal("valid IP and CIDR entries were rejected")
	}
	want := []string{"192.0.2.1", "192.0.2.0/24", "2001:db8::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized entries = %v, want %v", got, want)
	}
	for _, entry := range []string{"proxy.example.test", "192.0.2.1/33", "fe80::1%eth0"} {
		if _, valid := NormalizeTrustedProxyEntries([]string{entry}); valid {
			t.Errorf("invalid proxy entry %q was accepted", entry)
		}
	}
}

func TestResolveClientIPProxyChain(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		value      string
		additional []string
		peer       string
		want       string
	}{
		{name: "real appended address wins", header: "X-Forwarded-For", value: "1.2.3.4, 203.0.113.9", want: "203.0.113.9"},
		{name: "skip configured proxy", header: "X-Forwarded-For", value: "203.0.113.9, 198.51.100.7", additional: []string{"198.51.100.0/24"}, want: "203.0.113.9"},
		{name: "all hops trusted", header: "X-Forwarded-For", value: "10.1.1.1, 10.0.0.2", want: "10.1.1.1"},
		{name: "invalid nearest hop returns peer", header: "X-Forwarded-For", value: "203.0.113.9, unknown", want: "10.0.0.1"},
		{name: "forwarded header", header: "Forwarded", value: `for=203.0.113.11;proto=https, for="[2001:db8::6]:8080"`, additional: []string{"2001:db8::6/128"}, want: "203.0.113.11"},
		{name: "mapped peer trusted", header: "X-Forwarded-For", value: "203.0.113.9", peer: "[::ffff:10.0.0.1]:443", want: "203.0.113.9"},
		{name: "untrusted peer ignores headers", header: "X-Forwarded-For", value: "203.0.113.9", peer: "8.8.8.8:1234", want: "8.8.8.8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peer := tt.peer
			if peer == "" {
				peer = "10.0.0.1:1234"
			}
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = peer
			req.Header.Set(tt.header, tt.value)
			got := ResolveClientIP(req, NewTrustedProxyResolver(tt.additional), "auto")
			if got != tt.want {
				t.Fatalf("ResolveClientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveClientIPPinnedHeader(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("X-Real-IP", "203.0.113.2")
	if got := ResolveClientIP(req, NewTrustedProxyResolver(nil), "X-Real-IP"); got != "203.0.113.2" {
		t.Fatalf("pinned header result = %q, want 203.0.113.2", got)
	}
}
