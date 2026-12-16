package server

import "testing"

func TestServerCertificateHostAllowedSupportsExactAndWildcardHosts(t *testing.T) {
	for _, test := range []struct {
		host    string
		domains []string
		want    bool
	}{
		{host: "caslink.example.com", domains: []string{"caslink.example.com"}, want: true},
		{host: "api.example.com", domains: []string{"*.example.com"}, want: true},
		{host: "a.api.example.com", domains: []string{"*.example.com"}, want: false},
		{host: "example.net", domains: []string{"*.example.com"}, want: false},
	} {
		if got := serverCertificateHostAllowed(test.host, test.domains); got != test.want {
			t.Errorf("serverCertificateHostAllowed(%q, %v) = %t, want %t", test.host, test.domains, got, test.want)
		}
	}
}
