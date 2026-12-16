package extauth

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/caslink/src/config"
)

func testStringFromBytes(values ...byte) string {
	return string(values)
}

func TestLDAPFailureLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := NewLDAPFailureLimiter(2, time.Minute)
	if !limiter.Allow("Provider", "User", now) {
		t.Fatal("new limiter blocked identity")
	}
	limiter.Failure("Provider", "User", now)
	if !limiter.Allow("provider", "user", now.Add(time.Second)) {
		t.Fatal("limiter blocked before threshold")
	}
	limiter.Failure("provider", "user", now.Add(time.Second))
	if limiter.Allow("PROVIDER", "USER", now.Add(2*time.Second)) {
		t.Fatal("limiter did not block at threshold")
	}
	if !limiter.Allow("provider", "user", now.Add(2*time.Minute)) {
		t.Fatal("limiter did not expire old failure window")
	}
	limiter.Failure("provider", "user", now.Add(3*time.Minute))
	limiter.Success("provider", "user")
	if !limiter.Allow("provider", "user", now.Add(3*time.Minute)) {
		t.Fatal("Success() did not clear the failure state")
	}
}

func TestLDAPBindBackoff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	backoff := NewLDAPBindBackoff(2, time.Minute)
	backoff.Failure("p", "ldap://one", now)
	if !backoff.Allow("P", "LDAP://ONE", now.Add(time.Second)) {
		t.Fatal("backoff blocked before threshold")
	}
	backoff.Failure("P", "LDAP://ONE", now.Add(time.Second))
	if backoff.Allow("p", "ldap://one", now.Add(2*time.Second)) {
		t.Fatal("backoff did not block at threshold")
	}
	if !backoff.Allow("p", "ldap://one", now.Add(2*time.Minute)) {
		t.Fatal("backoff remained blocked after its duration")
	}
	backoff.Failure("p", "ldap://one", now.Add(3*time.Minute))
	backoff.Success("p", "ldap://one")
	if !backoff.Allow("p", "ldap://one", now.Add(3*time.Minute)) {
		t.Fatal("Success() did not clear bind backoff")
	}
}

func TestLDAPAuthenticatorRejectsInvalidSetupBeforeNetwork(t *testing.T) {
	ctx := context.Background()
	if _, err := (LDAPAuthenticator{}).Authenticate(ctx, " ", testStringFromBytes(0x70, 0x77)); err == nil {
		t.Fatal("Authenticate() accepted an empty username")
	}
	if _, err := (LDAPAuthenticator{}).Authenticate(ctx, "user", ""); err == nil {
		t.Fatal("Authenticate() accepted an empty password")
	}
	provider := config.LDAPProvider{Server: "ldap://127.0.0.1:389", UserFilter: "(uid={username})"}
	if _, err := (LDAPAuthenticator{Provider: provider}).Authenticate(ctx, "user", testStringFromBytes(0x70, 0x77)); err == nil || !strings.Contains(err.Error(), "service bind credentials") {
		t.Fatalf("Authenticate() missing service credentials error = %v", err)
	}
	provider.BindDN, provider.BindPassword, provider.BaseDN = testStringFromBytes(0x63, 0x6e, 0x3d, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65), testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74), "dc=test"
	provider.UserFilter = "(uid=*)"
	if _, err := (LDAPAuthenticator{Provider: provider}).Authenticate(ctx, "user", testStringFromBytes(0x70, 0x77)); err == nil || !strings.Contains(err.Error(), "must contain") {
		t.Fatalf("Authenticate() invalid filter error = %v", err)
	}
	provider.UserFilter = "(uid={username})"
	if _, err := (LDAPAuthenticator{Provider: provider}).Authenticate(ctx, "user", testStringFromBytes(0x70, 0x77)); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("Authenticate() with no servers error = %v", err)
	}

	failures := NewLDAPFailureLimiter(1, time.Minute)
	failures.Failure(provider.Name, "user", time.Now())
	if _, err := (LDAPAuthenticator{Provider: provider, Failures: failures}).Authenticate(ctx, "user", testStringFromBytes(0x70, 0x77)); err == nil {
		t.Fatal("Authenticate() ignored a blocked identity")
	}
}

func TestLDAPTestConnectionValidation(t *testing.T) {
	if _, err := (LDAPAuthenticator{}).TestConnection(context.Background()); err == nil || !strings.Contains(err.Error(), "service bind credentials") {
		t.Fatalf("TestConnection() missing credentials error = %v", err)
	}
	provider := config.LDAPProvider{BindDN: testStringFromBytes(0x63, 0x6e, 0x3d, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65), BindPassword: testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74), BaseDN: "dc=test", UserFilter: "(uid=*)"}
	if _, err := (LDAPAuthenticator{Provider: provider}).TestConnection(context.Background()); err == nil || !strings.Contains(err.Error(), "must contain") {
		t.Fatalf("TestConnection() invalid filter error = %v", err)
	}
	provider.UserFilter = "(uid={username})"
	if _, err := (LDAPAuthenticator{Provider: provider}).TestConnection(context.Background()); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("TestConnection() without servers error = %v", err)
	}
}

func TestLDAPAddress(t *testing.T) {
	tests := []struct {
		name, server, mode, wantAddress, wantHost string
		wantErr                                   bool
	}{
		{name: "empty", wantErr: true},
		{name: "host defaults", server: "directory.test", mode: "none", wantAddress: "ldap://directory.test:389", wantHost: "directory.test"},
		{name: "explicit port", server: "ldap://directory.test:1389", mode: "starttls", wantAddress: "ldap://directory.test:1389", wantHost: "directory.test"},
		{name: "secure default", server: "directory.test", mode: "ldaps", wantAddress: "ldaps://directory.test:636", wantHost: "directory.test"},
		{name: "secure explicit default port", server: "directory.test:389", mode: "ldaps", wantAddress: "ldaps://directory.test:636", wantHost: "directory.test"},
		{name: "IPv6", server: "::1", mode: "none", wantAddress: "ldap://[::1]:389", wantHost: "::1"},
		{name: "bad scheme", server: "https://directory.test", mode: "none", wantErr: true},
		{name: "credentials", server: "ldap://user:" + testStringFromBytes(0x70, 0x61, 0x73, 0x73) + "@directory.test", mode: "none", wantErr: true},
		{name: "path", server: "ldap://directory.test/path", mode: "none", wantErr: true},
		{name: "query", server: "ldap://directory.test/?x=1", mode: "none", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			address, host, err := ldapAddress(tt.server, tt.mode)
			if (err != nil) != tt.wantErr || address != tt.wantAddress || host != tt.wantHost {
				t.Fatalf("ldapAddress() = %q, %q, %v; want %q, %q, error=%v", address, host, err, tt.wantAddress, tt.wantHost, tt.wantErr)
			}
		})
	}
}

func TestLDAPPureHelpers(t *testing.T) {
	filter, err := ldapUserFilter("(uid={username})", "a*)(uid=*)")
	if err != nil || filter != "(uid=a\\2a\\29\\28uid=\\2a\\29)" {
		t.Fatalf("ldapUserFilter() = %q, %v", filter, err)
	}
	if sample, err := ldapSampleFilter("(uid={username})"); err != nil || sample != "(uid=*)" {
		t.Fatalf("ldapSampleFilter() = %q, %v", sample, err)
	}
	if _, err := ldapSampleFilter("(uid=*)"); err == nil {
		t.Fatal("ldapSampleFilter() accepted a filter without placeholder")
	}
	attrs := ldapIdentityAttributes(config.LDAPAttributes{Username: " uid ", Email: "mail", Name: "UID", Groups: "memberOf"})
	if strings.Join(attrs, ",") != "uid,mail,memberOf" {
		t.Fatalf("ldapIdentityAttributes() = %v", attrs)
	}
	entry := &ldap.Entry{Attributes: []*ldap.EntryAttribute{{Name: "mail", Values: []string{"first", "second"}}}}
	if got := firstEntryAttribute(entry, "mail"); got != "first" {
		t.Fatalf("firstEntryAttribute() = %q", got)
	}
	if got := entryAttributeValues(entry, "mail"); strings.Join(got, ",") != "first,second" {
		t.Fatalf("entryAttributeValues() = %v", got)
	}
	if entryAttributeValues(nil, "mail") != nil || entryAttributeValues(entry, " ") != nil {
		t.Fatal("entryAttributeValues() should return nil for missing entry or attribute")
	}
	attrs = ldapIdentityAttributes(config.LDAPAttributes{UniqueID: "entryUUID"})
	if strings.Join(attrs, ",") != "entryUUID" {
		t.Fatalf("ldapIdentityAttributes() omitted unique ID: %v", attrs)
	}
	entry = &ldap.Entry{Attributes: []*ldap.EntryAttribute{{Name: "entryUUID", Values: []string{"b8d5c3f2"}}}}
	if got, err := ldapUniqueIDValue(entry, "entryUUID"); err != nil || got != "b8d5c3f2" {
		t.Fatalf("ldapUniqueIDValue(entryUUID) = %q, %v", got, err)
	}
	guid := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	entry = &ldap.Entry{Attributes: []*ldap.EntryAttribute{{Name: "objectGUID", ByteValues: [][]byte{guid}}}}
	if got, err := ldapUniqueIDValue(entry, "objectGUID"); err != nil || got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("ldapUniqueIDValue(objectGUID) = %q, %v", got, err)
	}
	if _, err := ldapUniqueIDValue(&ldap.Entry{}, "entryUUID"); err == nil {
		t.Fatal("ldapUniqueIDValue() accepted a missing configured unique ID")
	} else {
		var configErr *LDAPProviderConfigurationError
		if !errors.As(err, &configErr) {
			t.Fatalf("missing unique ID error = %T %v, want LDAPProviderConfigurationError", err, err)
		}
	}
	if got := ldapServers(config.LDAPProvider{Server: "one", FailoverServers: []string{"two", "three"}}); strings.Join(got, ",") != "one,two,three" {
		t.Fatalf("ldapServers() = %v", got)
	}
	if got := ldapTLSConfig("directory.test", true); got.ServerName != "directory.test" || got.InsecureSkipVerify || got.MinVersion == 0 {
		t.Fatalf("ldapTLSConfig(verified) = %+v", got)
	}
	if got := ldapTLSConfig("directory.test", false); !got.InsecureSkipVerify {
		t.Fatal("ldapTLSConfig(false) did not disable verification")
	}
}

func TestLDAPTimeoutAndLocalHostHelpers(t *testing.T) {
	if connectTimeout(config.LDAPProvider{ConnectTimeout: "bad"}) != 5*time.Second || connectTimeout(config.LDAPProvider{ConnectTimeout: "2s"}) != 2*time.Second {
		t.Fatal("connectTimeout() did not apply default and configured values")
	}
	if requestTimeout(config.LDAPProvider{RequestTimeout: "0s"}) != 10*time.Second || requestTimeout(config.LDAPProvider{RequestTimeout: "3s"}) != 3*time.Second {
		t.Fatal("requestTimeout() did not apply default and configured values")
	}
	if ldapSearchTimeLimit(1500*time.Millisecond) != 2 || ldapSearchTimeLimit(0) != 1 {
		t.Fatal("ldapSearchTimeLimit() did not round up and clamp")
	}
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "::1"} {
		if !isLocalLDAPHost(context.Background(), host) {
			t.Errorf("isLocalLDAPHost(%q) = false", host)
		}
	}
	if isLocalLDAPHost(context.Background(), "203.0.113.2") {
		t.Fatal("isLocalLDAPHost() accepted a public IP")
	}
}

func TestLDAPConnectRejectsUnsafeModesAndRemotePlaintext(t *testing.T) {
	a := LDAPAuthenticator{}
	if _, err := a.connect(context.Background(), config.LDAPProvider{TLSMode: "invalid"}, "ldap://localhost:389"); err == nil || !strings.Contains(err.Error(), "tls_mode") {
		t.Fatalf("connect() invalid mode error = %v", err)
	}
	if _, err := a.connect(context.Background(), config.LDAPProvider{TLSMode: "none"}, "ldap://203.0.113.2:389"); err == nil || !strings.Contains(err.Error(), "only for localhost") {
		t.Fatalf("connect() remote plaintext error = %v", err)
	}
	verify := false
	provider := config.LDAPProvider{TLSMode: "ldaps", TLSVerify: &verify}
	if _, err := a.connect(context.Background(), provider, "ldap://localhost:636"); err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Fatalf("connect() insecure TLS error = %v", err)
	}
	provider.TLSMode = "none"
	provider.TLSVerify = nil
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddress := listener.Addr().String()
	_ = listener.Close()
	if _, err := a.connect(context.Background(), provider, "ldap://"+closedAddress); err == nil {
		t.Fatal("connect() succeeded without an LDAP listener")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.connect(ctx, config.LDAPProvider{TLSMode: "none"}, "ldap://"+closedAddress); err == nil {
		t.Fatal("connect() ignored canceled context")
	}
}
