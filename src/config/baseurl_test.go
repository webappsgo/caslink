package config

import (
	"crypto/tls"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeDomainEntry(t *testing.T) {
	tests := []struct {
		input string
		want  string
		valid bool
	}{
		{input: "https://MyApp.com:8443/path?q=1#section", want: "myapp.com", valid: true},
		{input: "http://Example.com./", want: "example.com", valid: true},
		{input: "example.com:8080/path", want: "example.com", valid: true},
		{input: "https://example.com/user@service/path", want: "example.com", valid: true},
		{input: "ftp://example.com", valid: false},
		{input: "https://user@example.com", valid: false},
		{input: "example.com:invalid", valid: false},
	}
	for _, test := range tests {
		got, err := NormalizeDomainEntry(test.input)
		if test.valid {
			if err != nil || got != test.want {
				t.Errorf("NormalizeDomainEntry(%q) = %q, %v; want %q", test.input, got, err, test.want)
			}
		} else if err == nil {
			t.Errorf("NormalizeDomainEntry(%q) = %q, want invalid", test.input, got)
		}
	}
}

func TestRequestBaseURL(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		header     string
		trusted    bool
		want       string
	}{
		{name: "default", want: "/"},
		{name: "configured", configured: "/app/", want: "/app"},
		{name: "trusted proxy wins", configured: "/app", header: "/proxy/", trusted: true, want: "/proxy"},
		{name: "untrusted proxy ignored", configured: "/app", header: "/proxy", want: "/app"},
		{name: "invalid proxy falls back", configured: "/app", header: "//evil", trusted: true, want: "/app"},
		{name: "invalid config falls back", configured: "https://example.test", want: "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				r.Header.Set("X-Forwarded-Prefix", tt.header)
			}
			r = r.WithContext(WithTrustedProxy(r.Context(), tt.trusted))
			if got := RequestBaseURL(r, tt.configured); got != tt.want {
				t.Fatalf("RequestBaseURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRequestContextPreservesResolvedAndOverlayMetadata(t *testing.T) {
	request := httptest.NewRequest("GET", "/mount/server/about", nil)
	ctx := WithOriginalPeer(request.Context(), "192.0.2.10:443", true)
	ctx = WithResolvedBaseURL(ctx, "/mount/")
	ctx = WithOverlayHost(ctx, "caslinkexample.onion")
	ctx = WithOnionAdvertisement(ctx, "caslinkexample.onion")
	request = request.WithContext(ctx)
	if got := OriginalPeer(request); got != "192.0.2.10:443" {
		t.Fatalf("OriginalPeer() = %q", got)
	}
	if got := RequestBaseURL(request, "/ignored"); got != "/mount" {
		t.Fatalf("RequestBaseURL() = %q, want resolved prefix", got)
	}
	if got := RequestOverlayHost(request); got != "caslinkexample.onion" {
		t.Fatalf("RequestOverlayHost() = %q", got)
	}
	if got := RequestOnionAdvertisement(request); got != "caslinkexample.onion" {
		t.Fatalf("RequestOnionAdvertisement() = %q", got)
	}
}

func TestRequestProtoTrustAndPriority(t *testing.T) {
	tests := []struct {
		name, host, forwardedHost, forwarded, forwardedSSL, urlScheme string
		trusted, tls                                                  bool
		want                                                          string
	}{
		{name: "forwarded proto priority", forwarded: "https", forwardedSSL: "off", urlScheme: "http", trusted: true, want: "https"},
		{name: "forwarded ssl", forwardedSSL: "on", trusted: true, want: "https"},
		{name: "url scheme", urlScheme: "https", trusted: true, want: "https"},
		{name: "untrusted headers ignored", forwarded: "https", forwardedSSL: "on", urlScheme: "https", want: "http"},
		{name: "direct TLS", tls: true, want: "https"},
		{name: "onion uses HTTP despite proxy scheme", host: "exampleonion.onion", forwarded: "https", urlScheme: "https", trusted: true, want: "http"},
		{name: "forwarded overlay host does not make clearnet request an overlay", host: "example.com", forwardedHost: "hiddenservice.onion", forwarded: "https", trusted: true, want: "https"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := tt.host
			if host == "" {
				host = "example.test"
			}
			r := httptest.NewRequest("GET", "http://"+host+"/", nil)
			if tt.forwardedHost != "" {
				r.Header.Set("X-Forwarded-Host", tt.forwardedHost)
			}
			if tt.forwarded != "" {
				r.Header.Set("X-Forwarded-Proto", tt.forwarded)
			}
			if tt.forwardedSSL != "" {
				r.Header.Set("X-Forwarded-Ssl", tt.forwardedSSL)
			}
			if tt.urlScheme != "" {
				r.Header.Set("X-Url-Scheme", tt.urlScheme)
			}
			if tt.tls {
				r.TLS = &tls.ConnectionState{}
			}
			r = r.WithContext(WithTrustedProxy(r.Context(), tt.trusted))
			if got := RequestProto(r); got != tt.want {
				t.Fatalf("RequestProto() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	for input, want := range map[string]string{"": "/", "/": "/", "/a/b/": "/a/b", "/a/../b": "/", "//host": "/", "/a?b": "/"} {
		if got := NormalizeBaseURL(input); got != want {
			t.Errorf("NormalizeBaseURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestPathWithBaseURL(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	for input, want := range map[string]string{"/server/setup": "/mount/server/setup", "/mount/server/setup": "/mount/server/setup", "https://example.test": "https://example.test", "relative": "relative"} {
		if got := PathWithBaseURL(r, "/mount", input); got != want {
			t.Errorf("PathWithBaseURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRequestFQDNTrustAndValidation(t *testing.T) {
	t.Run("trusted forwarded host", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "internal.example.com"
		r.Header.Set("X-Forwarded-Host", "public.example.com:8443")
		r = r.WithContext(WithTrustedProxy(r.Context(), true))
		if got, want := RequestFQDN(r, "internal.example.com"), "public.example.com:8443"; got != want {
			t.Fatalf("RequestFQDN() = %q, want %q", got, want)
		}
	})
	t.Run("untrusted host injection falls back to config", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "attacker.example"
		r.Header.Set("X-Forwarded-Host", "spoofed.example")
		if got, want := RequestFQDN(r, "public.example.com"), "public.example.com"; got != want {
			t.Fatalf("RequestFQDN() = %q, want %q", got, want)
		}
	})
	t.Run("request host with matching configured port", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "public.example.com:8443"
		if got, want := RequestFQDN(r, "public.example.com"), "public.example.com:8443"; got != want {
			t.Fatalf("RequestFQDN() = %q, want %q", got, want)
		}
	})
}

func TestRequestFQDNDoesNotInventLocalhost(t *testing.T) {
	previousHostnameLookup, previousPublicIPLookup := systemHostnameLookup, publicIPLookup
	systemHostnameLookup = func() string { return "" }
	publicIPLookup = func() string { return "" }
	t.Cleanup(func() {
		systemHostnameLookup, publicIPLookup = previousHostnameLookup, previousPublicIPLookup
	})
	t.Setenv("HOSTNAME", "")
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = ""
	if got := RequestFQDN(r, ""); got != "" {
		t.Fatalf("RequestFQDN() = %q, want empty for unresolved host", got)
	}
	if got := RequestAuthority(r, "", 8080); got != "" {
		t.Fatalf("RequestAuthority() = %q, want empty for unresolved host", got)
	}
}

func TestStartupFQDNUsesDOMAINInsteadOfReferenceFQDN(t *testing.T) {
	if got := StartupFQDN([]string{"example.com", "www.example.com"}, "production"); got != "example.com" {
		t.Fatalf("StartupFQDN() = %q, want first configured DOMAIN", got)
	}
	if got := StartupFQDN([]string{"invalid", "example.com"}, "production"); got == "invalid" {
		t.Fatalf("StartupFQDN() accepted invalid DOMAIN %q", got)
	}
}

func TestFQDNNeverReturnsLocalhost(t *testing.T) {
	if got := StartupFQDN([]string{"localhost", "example.test"}, "development"); got == "localhost" {
		t.Fatal("StartupFQDN() returned localhost")
	}
	if got := RequestFQDNMode(httptest.NewRequest("GET", "http://elsewhere/", nil), "localhost", "development"); got == "localhost" {
		t.Fatal("RequestFQDNMode() returned configured localhost")
	}
	r := httptest.NewRequest("GET", "http://localhost/", nil)
	if got := RequestFQDNMode(r, "", "development"); got == "localhost" {
		t.Fatal("RequestFQDNMode() returned localhost")
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1/", nil)
	if got := RequestFQDNMode(r, "", "development"); got == "127.0.0.1" {
		t.Fatal("RequestFQDNMode() returned a loopback address")
	}
}

func TestConfiguredRequestAuthorityIgnoresReferenceFQDN(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.FQDN = "reference.example.net"
	cfg.Server.Domains = []string{"public.example.com"}
	cfg.Server.Mode = "production"
	cfg.Server.Port = 8080
	r := httptest.NewRequest("GET", "http://attacker.example.net/", nil)
	r.Host = "attacker.example.net"
	if got, want := RequestAuthorityConfigured(r, cfg, 8080), "public.example.com:8080"; got != want {
		t.Fatalf("RequestAuthorityConfigured() = %q, want %q", got, want)
	}
	if got, want := BuildURL(r, "/healthz", cfg), "http://public.example.com:8080/healthz"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
	cfg.Server.BaseURL = "/mount"
	if got, want := BuildURL(r, "/healthz", cfg), "http://public.example.com:8080/mount/healthz"; got != want {
		t.Fatalf("BuildURL() with a base path = %q, want %q", got, want)
	}
}

func TestConfiguredRequestAuthorityHonorsMatchedOverlayHost(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Domains = []string{"public.example.com"}
	r := httptest.NewRequest("GET", "http://hiddenservice.onion/", nil)
	r = r.WithContext(WithOverlayHost(r.Context(), "hiddenservice.onion"))
	r = r.WithContext(WithOriginalPeer(r.Context(), "127.0.0.1:40000", true))
	if got := RequestAuthorityConfigured(r, cfg, 8080); got != "hiddenservice.onion" {
		t.Fatalf("RequestAuthorityConfigured() = %q, want overlay host without port", got)
	}
}

func TestRequestFQDNUsesDomainAllowlistAndRejectsInjection(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "api.example.com"
	r = r.WithContext(WithTrustedProxy(r.Context(), false))
	if got := RequestFQDNMode(r, "example.com,other.example", "production"); got != "example.com" {
		t.Fatalf("unlisted request host = %q, want primary DOMAIN", got)
	}
	r.Host = "api.example.com"
	if got := RequestFQDNMode(r, "example.com,www.example.com", "production"); got != "api.example.com" {
		t.Fatalf("subdomain request host = %q, want api.example.com", got)
	}
	r.Host = "localhost"
	if got := RequestFQDNMode(r, "", "production"); got == "localhost" {
		t.Fatal("production resolver accepted localhost")
	}
}

func TestRequestFQDNUsesOnlyOwnHostsWhenDomainIsEmpty(t *testing.T) {
	previousHostnameLookup, previousPublicIPLookup := systemHostnameLookup, publicIPLookup
	systemHostnameLookup = func() string { return "owned.example.com" }
	publicIPLookup = func() string { return "" }
	defer func() {
		systemHostnameLookup, publicIPLookup = previousHostnameLookup, previousPublicIPLookup
	}()

	request := httptest.NewRequest("GET", "http://evil.example.net/", nil)
	request.Host = "evil.example.net"
	if got := RequestFQDNMode(request, "", "production"); got != "owned.example.com" {
		t.Fatalf("unowned request Host resolved to %q, want the node hostname", got)
	}
	request.Host = "owned.example.com"
	if got := RequestFQDNMode(request, "", "production"); got != "owned.example.com" {
		t.Fatalf("node's own request Host resolved to %q, want own hostname", got)
	}
	if !isOwnRequestHost("localhost", nil, "", false) || !isOwnRequestHost("127.0.0.1", nil, "", false) {
		t.Fatal("the node's loopback names are not in its own-host set")
	}
}

func TestRequestFQDNRecognizesPublicOriginHostAsOwn(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Domains = nil
	cfg.Server.PublicOrigin = "https://links.example.com"
	request := httptest.NewRequest("GET", "https://links.example.com/", nil)
	request.Host = "links.example.com"
	if got := RequestFQDNConfigured(request, &ServerConfig{Server: cfg.Server}); got != "links.example.com" {
		t.Fatalf("RequestFQDNConfigured() for server.public_origin host = %q, want links.example.com", got)
	}
}

func TestIsOwnOriginDoesNotTrustRequestHostAlone(t *testing.T) {
	previousHostnameLookup, previousPublicIPLookup := systemHostnameLookup, publicIPLookup
	systemHostnameLookup = func() string { return "node.example.com" }
	publicIPLookup = func() string { return "" }
	defer func() {
		systemHostnameLookup, publicIPLookup = previousHostnameLookup, previousPublicIPLookup
	}()

	cfg := &ServerConfig{Server: ServerSettings{Mode: "production", ListenPort: 8080}}
	request := httptest.NewRequest("GET", "http://evil.example.net:8080/", nil)
	request.Host = "evil.example.net:8080"
	if IsOwnOrigin(request, cfg, "http://evil.example.net:8080") {
		t.Fatal("an Origin matching only the untrusted request Host was accepted")
	}
	if !IsOwnOrigin(request, cfg, "http://node.example.com:8080") {
		t.Fatal("the node's own hostname was not accepted independently of request Host")
	}
}

func TestIsOwnOriginIncludesConfiguredOriginsAndListenerPorts(t *testing.T) {
	cfg := &ServerConfig{Server: ServerSettings{
		Mode: "production", PublicOrigin: "https://links.example.com",
		ListenPort: 8080, TLSListenPort: 8443, Domains: []string{"example.com"},
	}}
	request := httptest.NewRequest("GET", "http://evil.example.net/", nil)
	request.Host = "evil.example.net"
	if !IsOwnOrigin(request, cfg, "https://links.example.com") {
		t.Fatal("the configured public origin was not recognized as own")
	}
	if !IsOwnOrigin(request, cfg, "https://example.com:8443") {
		t.Fatal("the configured DOMAIN host and HTTPS listener were not recognized as own")
	}
	if IsOwnOrigin(request, cfg, "https://example.com:8080") {
		t.Fatal("an origin on a port not served by the HTTPS listener was accepted")
	}
}

func TestIsValidHostModeRules(t *testing.T) {
	for _, test := range []struct {
		host      string
		dev, want bool
	}{
		{"api.example.co.uk", false, true}, {"app.test", false, false}, {"app.test", true, true},
		{"caslink", true, true}, {"caslink", false, false},
		{"localhost", true, true}, {"localhost", false, false}, {"192.168.1.2", true, false}, {"co.uk", false, false},
	} {
		if got := IsValidHost(test.host, test.dev, "caslink"); got != test.want {
			t.Errorf("IsValidHost(%q, %v) = %v, want %v", test.host, test.dev, got, test.want)
		}
	}
}

func TestDomainDoesNotAcceptOverlayAddresses(t *testing.T) {
	for _, domain := range []string{"service.onion", "site.b32.i2p", "node.exit"} {
		if IsValidDomain(domain, false, "caslink") {
			t.Errorf("IsValidDomain(%q) accepted an overlay address", domain)
		}
	}
	if !IsValidHost("service.onion", false, "caslink") {
		t.Fatal("request-host validation should still recognize a Tor address")
	}
}

func TestSingleDomainLearnsWildcardAfterThreeTrustedSamples(t *testing.T) {
	ConfigureURLDetection(URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true}, "example.com")
	domainLearning.Lock()
	domainLearning.observations["example.com"] = nil
	domainLearning.Unlock()
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "internal"
		r.Header.Set("X-Forwarded-Host", "api.example.com")
		r = r.WithContext(WithTrustedProxy(r.Context(), true))
		if got := RequestFQDNMode(r, "example.com", "production"); got != "example.com" {
			t.Fatalf("sample %d result = %q, want primary until threshold", i+1, got)
		}
	}
	if DomainAllowed("api.example.com", []string{"example.com"}, false) {
		t.Fatal("wildcard inferred before third sample")
	}
	if GetWildcardDomain() != "" {
		t.Fatal("wildcard was exposed before the sample threshold")
	}
	if LearnedOriginsExist() || len(LearnedPublicHosts()) != 0 {
		t.Fatal("learned origins were exposed before the sample threshold")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "internal"
	r.Header.Set("X-Forwarded-Host", "api.example.com")
	r = r.WithContext(WithTrustedProxy(r.Context(), true))
	if got := RequestFQDNMode(r, "example.com", "production"); got != "api.example.com" {
		t.Fatalf("third sample result = %q, want learned subdomain", got)
	}
	if !DomainAllowed("www.example.com", []string{"example.com"}, false) {
		t.Fatal("wildcard was not exposed after third sample")
	}
	if got := GetWildcardDomain(); got != "*.example.com" {
		t.Fatalf("GetWildcardDomain() = %q, want *.example.com", got)
	}
	if !LearnedOriginsExist() {
		t.Fatal("LearnedOriginsExist() = false after the sample threshold")
	}
	if got := GetBaseDomain(); got != "example.com" {
		t.Fatalf("GetBaseDomain() = %q, want example.com", got)
	}
}

func TestLearnedPublicHostsRequireSampleThreshold(t *testing.T) {
	ConfigureURLDetection(URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true})
	domainLearning.Lock()
	delete(domainLearning.learned, "example.org")
	delete(domainLearning.observations, "example.org")
	domainLearning.Unlock()
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "internal"
		r.Header.Set("X-Forwarded-Host", "api.example.org")
		r = r.WithContext(WithTrustedProxy(r.Context(), true))
		if got := RequestFQDNMode(r, "", "production"); got != "api.example.org" {
			t.Fatalf("sample %d resolved host = %q", i+1, got)
		}
		if i < 2 && len(LearnedPublicHosts()) != 0 {
			t.Fatalf("host exposed after only %d samples", i+1)
		}
	}
	if got := LearnedPublicHosts(); len(got) != 1 || got[0] != "api.example.org" {
		t.Fatalf("LearnedPublicHosts() = %#v, want the sampled public host", got)
	}
}

func TestNoDomainLearnsPrimaryAcrossProxyHosts(t *testing.T) {
	ConfigureURLDetection(URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true})
	domainLearning.Lock()
	delete(domainLearning.learned, "example.com")
	domainLearning.Unlock()
	for _, host := range []string{"www.example.com", "api.example.com", "example.com"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "internal"
		r.Header.Set("X-Forwarded-Host", host)
		r = r.WithContext(WithTrustedProxy(r.Context(), true))
		if got := RequestFQDNMode(r, "", "production"); got != host {
			t.Fatalf("observed host = %q, want %q", got, host)
		}
	}
	if got := learnedPrimary("api.example.com"); got != "example.com" {
		t.Fatalf("learned primary = %q, want apex example.com", got)
	}
	if got := GetWildcardDomain(); got != "*.example.com" {
		t.Fatalf("GetWildcardDomain() = %q, want *.example.com", got)
	}
	if got := GetBaseDomain(); got != "example.com" {
		t.Fatalf("GetBaseDomain() = %q, want example.com", got)
	}
	if !DomainAllowed("shop.example.com", nil, false) {
		t.Fatal("learned base-domain wildcard was not exposed")
	}
}

func TestTrustedProxyMayResolvePublicIPBeforeHostname(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Domains = nil
	cfg.Server.Mode = "production"
	r := httptest.NewRequest("GET", "http://internal/", nil)
	r.Host = "internal"
	r.Header.Set("X-Forwarded-Host", "8.8.8.8")
	r = r.WithContext(WithTrustedProxy(r.Context(), true))
	if got := RequestFQDNConfigured(r, cfg); got != "8.8.8.8" {
		t.Fatalf("RequestFQDNConfigured() = %q, want trusted public IP fallback", got)
	}
	r.Header.Set("X-Forwarded-Host", "192.168.1.10")
	if got := RequestFQDNConfigured(r, cfg); got == "192.168.1.10" {
		t.Fatal("trusted proxy private IP must not be used as a public hostname")
	}
}

func TestRequestAuthorityPortPriority(t *testing.T) {
	tests := []struct {
		name, requestURL, host, forwardedPort string
		configured, overlayHost               string
		trusted                               bool
		listenPort                            int
		want                                  string
	}{
		{name: "trusted forwarded port wins", requestURL: "http://app.example.test/", host: "app.example.test", forwardedPort: "8443", configured: "app.example.test", trusted: true, listenPort: 8080, want: "app.example.test:8443"},
		{name: "host port wins over listener", requestURL: "http://app.example.test:9000/", host: "app.example.test:9000", configured: "app.example.test", listenPort: 8080, want: "app.example.test:9000"},
		{name: "listener port", requestURL: "http://app.example.test/", host: "app.example.test", configured: "app.example.test", listenPort: 8080, want: "app.example.test:8080"},
		{name: "default http port omitted", requestURL: "http://app.example.test/", host: "app.example.test", configured: "app.example.test", want: "app.example.test"},
		{name: "untrusted forwarded port ignored", requestURL: "http://app.example.test/", host: "app.example.test", forwardedPort: "8443", configured: "app.example.test", listenPort: 80, want: "app.example.test"},
		{name: "onion address omits listener port", requestURL: "http://exampleonion.onion/", host: "exampleonion.onion", overlayHost: "exampleonion.onion", listenPort: 8080, want: "exampleonion.onion"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tt.requestURL, nil)
			r.Host = tt.host
			if tt.overlayHost != "" {
				r = r.WithContext(WithOverlayHost(r.Context(), tt.overlayHost))
			}
			if tt.forwardedPort != "" {
				r.Header.Set("X-Forwarded-Port", tt.forwardedPort)
			}
			r = r.WithContext(WithTrustedProxy(r.Context(), tt.trusted))
			got := RequestAuthority(r, tt.configured, tt.listenPort)
			if tt.overlayHost != "" {
				cfg := DefaultConfig()
				got = RequestAuthorityConfigured(r, cfg, tt.listenPort)
			}
			if got != tt.want {
				t.Fatalf("RequestAuthority() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEffectivePortUsesBoundPortWhenConfiguredForAutoSelect(t *testing.T) {
	tests := []struct {
		name   string
		config ServerSettings
		want   int
	}{
		{name: "configured", config: ServerSettings{Port: 8080}, want: 8080},
		{name: "auto selected", config: ServerSettings{ListenPort: 43123}, want: 43123},
		{name: "bound port takes precedence", config: ServerSettings{Port: 8080, ListenPort: 43123}, want: 43123},
	}
	for _, test := range tests {
		if got := test.config.EffectivePort(); got != test.want {
			t.Errorf("%s: EffectivePort() = %d, want %d", test.name, got, test.want)
		}
	}
}

func TestEffectivePortForProtoUsesMatchingListener(t *testing.T) {
	cfg := ServerSettings{Port: 8080, ListenPort: 43123, TLSListenPort: 9443}
	if got := cfg.EffectivePortForProto("http"); got != 43123 {
		t.Fatalf("HTTP effective port = %d, want 43123", got)
	}
	if got := cfg.EffectivePortForProto("https"); got != 9443 {
		t.Fatalf("HTTPS effective port = %d, want 9443", got)
	}
	if got := (ServerSettings{Port: 8080}).EffectivePortForProto("https"); got != 0 {
		t.Fatalf("proxied HTTPS effective port = %d, want 0 so scheme default is used", got)
	}
}

func TestSchemeWithoutRequestUsesOriginListenerProxyAndHTTPOrder(t *testing.T) {
	domainLearning.Lock()
	domainLearning.lastProxyScheme = "https"
	domainLearning.Unlock()
	t.Cleanup(func() {
		domainLearning.Lock()
		domainLearning.lastProxyScheme = ""
		domainLearning.Unlock()
	})
	tests := []struct {
		name     string
		settings ServerSettings
		want     string
	}{
		{name: "fixed origin wins", settings: ServerSettings{PublicOrigin: "https://links.example.test", Port: 8080}, want: "https"},
		{name: "HTTPS listener wins", settings: ServerSettings{SSL: SSLConfig{Enabled: true}, Port: 8080}, want: "https"},
		{name: "trusted proxy observation", settings: ServerSettings{Port: 8080}, want: "https"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SchemeWithoutRequest(test.settings); got != test.want {
				t.Fatalf("SchemeWithoutRequest() = %q, want %q", got, test.want)
			}
		})
	}
	domainLearning.Lock()
	domainLearning.lastProxyScheme = ""
	domainLearning.Unlock()
	if got := SchemeWithoutRequest(ServerSettings{Port: 8080}); got != "http" {
		t.Fatalf("unconfigured scheme = %q, want http", got)
	}
}

func TestRequestProtoRemembersOnlyTrustedProxySchemes(t *testing.T) {
	domainLearning.Lock()
	domainLearning.lastProxyScheme = ""
	domainLearning.Unlock()
	request := httptest.NewRequest("GET", "http://links.example.test/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	RequestProto(request)
	if got := SchemeWithoutRequest(ServerSettings{}); got != "http" {
		t.Fatalf("untrusted proxy scheme was remembered: %q", got)
	}
	request = request.WithContext(WithTrustedProxy(request.Context(), true))
	if got := RequestProto(request); got != "https" {
		t.Fatalf("RequestProto() = %q, want https", got)
	}
	if got := SchemeWithoutRequest(ServerSettings{}); got != "https" {
		t.Fatalf("trusted proxy scheme was not remembered: %q", got)
	}
	domainLearning.Lock()
	domainLearning.lastProxyScheme = ""
	domainLearning.Unlock()
}

func TestRequestFQDNPersistsValidatedTrustedProxyOrigin(t *testing.T) {
	ConfigureURLDetection(URLDetectionConfig{Learning: false, LiveReload: false})
	var savedHost, savedScheme string
	var savedAt time.Time
	ConfigureLearnedOriginScheme("", "", func(host, scheme string, observedAt time.Time) error {
		savedHost, savedScheme, savedAt = host, scheme, observedAt
		return nil
	})
	t.Cleanup(func() { ConfigureLearnedOriginScheme("", "", nil) })
	request := httptest.NewRequest("GET", "http://links.example.com/", nil)
	request.Header.Set("X-Forwarded-Host", "links.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request = request.WithContext(WithTrustedProxy(request.Context(), true))
	if got := RequestFQDNMode(request, "", "production"); got != "links.example.com" {
		t.Fatalf("RequestFQDNMode() = %q, want links.example.com", got)
	}
	if savedHost != "links.example.com" || savedScheme != "https" || savedAt.IsZero() {
		t.Fatalf("persisted observation = (%q, %q, %v)", savedHost, savedScheme, savedAt)
	}
}

func TestActivationBaseURLUsesConfiguredOriginInsteadOfRequestHost(t *testing.T) {
	cfg := &ServerConfig{Server: ServerSettings{Domains: []string{"links.example.com"}, Port: 8080, BaseURL: "/short"}}
	if got := ActivationBaseURL(cfg); got != "http://links.example.com:8080/short" {
		t.Fatalf("ActivationBaseURL() = %q, want configured DOMAIN origin", got)
	}
	cfg.Server.PublicOrigin = "https://fixed.example.com"
	if got := ActivationBaseURL(cfg); got != "https://fixed.example.com/short" {
		t.Fatalf("ActivationBaseURL() = %q, want fixed public origin", got)
	}
	if got := ActivationBaseURL(&ServerConfig{}); got != "" {
		t.Fatalf("ActivationBaseURL() without configured origin = %q, want empty", got)
	}
}

func TestStartupOriginIncludesResolvedNonDefaultListenerPort(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  *ServerConfig
		want string
	}{
		{name: "configured listener", cfg: &ServerConfig{Server: ServerSettings{Domains: []string{"links.example.com"}, Port: 64581}}, want: "http://links.example.com:64581"},
		{name: "default listener", cfg: &ServerConfig{Server: ServerSettings{Domains: []string{"links.example.com"}, Port: 80}}, want: "http://links.example.com"},
		{name: "fixed public origin", cfg: &ServerConfig{Server: ServerSettings{Domains: []string{"links.example.com"}, Port: 64581, PublicOrigin: "https://fixed.example.com:8443"}}, want: "https://fixed.example.com:8443"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := StartupOrigin(test.cfg); got != test.want {
				t.Fatalf("StartupOrigin() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNetworkAddressCacheCoalescesConcurrentLookups(t *testing.T) {
	var calls atomic.Int32
	cache := networkAddressCache{lookup: func() (networkAddressSnapshot, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return networkAddressSnapshot{
			addresses:  []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			publicIPv4: "203.0.113.10",
		}, nil
	}}

	var workers sync.WaitGroup
	for range 64 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			snapshot, err := cache.get()
			if err != nil {
				t.Errorf("network address lookup failed: %v", err)
				return
			}
			if len(snapshot.addresses) != 1 || snapshot.addresses[0].String() != "192.0.2.10" || snapshot.publicIPv4 != "203.0.113.10" {
				t.Errorf("network address snapshot = %#v", snapshot)
			}
		}()
	}
	workers.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("network address lookup count = %d, want 1 for concurrent requests", got)
	}
}

func TestNetworkAddressCacheHotPathDoesNotWaitForRefreshLock(t *testing.T) {
	want := networkAddressSnapshot{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
	var lookups atomic.Int32
	cache := networkAddressCache{lookup: func() (networkAddressSnapshot, error) {
		lookups.Add(1)
		return want, nil
	}}
	cache.value.Store(&networkAddressCacheEntry{expires: time.Now().Add(time.Minute), snapshot: want})
	cache.mu.Lock()
	done := make(chan networkAddressSnapshot, 1)
	go func() {
		snapshot, err := cache.get()
		if err != nil {
			t.Errorf("cached network address lookup failed: %v", err)
		}
		done <- snapshot
	}()

	select {
	case got := <-done:
		cache.mu.Unlock()
		if len(got.addresses) != 1 || got.addresses[0] != want.addresses[0] {
			t.Fatalf("cached network address snapshot = %#v, want %#v", got, want)
		}
		if got := lookups.Load(); got != 0 {
			t.Fatalf("cached lookup refreshed %d times while the snapshot was valid", got)
		}
	case <-time.After(time.Second):
		cache.mu.Unlock()
		t.Fatal("cached lookup waited for the refresh mutex")
	}
}
