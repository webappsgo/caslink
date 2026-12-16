package extauth

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestDefaultTesters(t *testing.T) {
	testers := Default()
	if testers.OIDC == nil || testers.LDAP == nil || testers.SAML == nil {
		t.Fatalf("Default() returned incomplete testers: %+v", testers)
	}
}

func TestHTTPGet(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("response"))
		}))
		defer server.Close()
		body, err := httpGet(context.Background(), server.URL)
		if err != nil || string(body) != "response" {
			t.Fatalf("httpGet() = %q, %v", body, err)
		}
	})

	t.Run("non-success status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		}))
		defer server.Close()
		if _, err := httpGet(context.Background(), server.URL); err == nil || !strings.Contains(err.Error(), "unexpected status 503") {
			t.Fatalf("httpGet() error = %v, want status error", err)
		}
	})

	t.Run("invalid URL", func(t *testing.T) {
		if _, err := httpGet(context.Background(), "://invalid"); err == nil {
			t.Fatal("httpGet() accepted an invalid URL")
		}
	})

	t.Run("canceled request", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(20 * time.Millisecond)
			_, _ = w.Write([]byte("late"))
		}))
		defer server.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := httpGet(ctx, server.URL); err == nil {
			t.Fatal("httpGet() ignored canceled context")
		}
	})
}

func TestOIDCDiscovery(t *testing.T) {
	t.Run("success trims issuer", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				t.Fatalf("discovery path = %q", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"issuer":"issuer","authorization_endpoint":"https://id.test/auth","token_endpoint":"https://id.test/token"}`))
		}))
		defer server.Close()
		got, err := (HTTPOIDCDiscoverer{}).Discover(context.Background(), "  "+server.URL+"/  ")
		if err != nil || got.AuthorizationEndpoint != "https://id.test/auth" || got.TokenEndpoint != "https://id.test/token" {
			t.Fatalf("Discover() = %+v, %v", got, err)
		}
	})

	for name, response := range map[string]string{
		"invalid JSON":      "{",
		"missing endpoints": `{"issuer":"issuer"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(response)) }))
			defer server.Close()
			if _, err := (HTTPOIDCDiscoverer{}).Discover(context.Background(), server.URL); err == nil {
				t.Fatal("Discover() accepted an invalid document")
			}
		})
	}
	if _, err := (HTTPOIDCDiscoverer{}).Discover(context.Background(), "  "); err == nil {
		t.Fatal("Discover() accepted an empty issuer")
	}
}

func TestLDAPDialTarget(t *testing.T) {
	tests := []struct {
		name     string
		provider config.LDAPProvider
		want     string
		wantTLS  bool
		wantErr  bool
	}{
		{name: "empty", wantErr: true},
		{name: "plain default port", provider: config.LDAPProvider{Server: "ldap://directory.test"}, want: "directory.test:389"},
		{name: "secure default port", provider: config.LDAPProvider{Server: "ldaps://directory.test"}, want: "directory.test:636", wantTLS: true},
		{name: "tls mode", provider: config.LDAPProvider{Server: "directory.test", TLSMode: "ldaps"}, want: "directory.test:636", wantTLS: true},
		{name: "explicit port", provider: config.LDAPProvider{Server: "ldap://directory.test:1389/"}, want: "directory.test:1389"},
		{name: "IPv6", provider: config.LDAPProvider{Server: "ldap://[::1]"}, want: "[::1]:389"},
		{name: "unsupported scheme still has host", provider: config.LDAPProvider{Server: "https://directory.test"}, want: "directory.test:389"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, tlsEnabled, err := ldapDialTarget(tt.provider)
			if (err != nil) != tt.wantErr || got != tt.want || tlsEnabled != tt.wantTLS {
				t.Fatalf("ldapDialTarget() = %q, %v, %v; want %q, %v, error=%v", got, tlsEnabled, err, tt.want, tt.wantTLS, tt.wantErr)
			}
		})
	}
}

func TestLDAPBindLocalConnectionAndFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()
	provider := config.LDAPProvider{Server: "ldap://" + addr, ConnectTimeout: "1s"}
	if err := (DialLDAPBinder{}).TestBind(context.Background(), provider); err != nil {
		t.Fatalf("TestBind() local connection error = %v", err)
	}
	_ = listener.Close()
	if err := (DialLDAPBinder{}).TestBind(context.Background(), provider); err == nil {
		t.Fatal("TestBind() succeeded after listener closed")
	}
}

func TestSAMLMetadataParsingAndFetch(t *testing.T) {
	const document = `<EntityDescriptor entityID="https://id.test/entity"><IDPSSODescriptor><SingleSignOnService Location="https://id.test/login"/><SingleSignOnService Location=""/></IDPSSODescriptor></EntityDescriptor>`
	got, err := ParseSAMLMetadata([]byte(document))
	if err != nil || got.EntityID != "https://id.test/entity" || len(got.SSOURLs) != 1 || got.SSOURLs[0] != "https://id.test/login" {
		t.Fatalf("ParseSAMLMetadata() = %+v, %v", got, err)
	}
	for _, body := range [][]byte{[]byte("<"), []byte(`<EntityDescriptor/>`)} {
		if _, err := ParseSAMLMetadata(body); err == nil {
			t.Fatalf("ParseSAMLMetadata(%q) succeeded", body)
		}
	}
	if _, err := (HTTPSAMLMetadataFetcher{}).Fetch(context.Background(), " "); err == nil {
		t.Fatal("Fetch() accepted an empty URL")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(document)) }))
	defer server.Close()
	fetched, err := (HTTPSAMLMetadataFetcher{}).Fetch(context.Background(), server.URL)
	if err != nil || fetched.EntityID != got.EntityID {
		t.Fatalf("Fetch() = %+v, %v", fetched, err)
	}
}
