package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service/acmedns"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestDomainEncryptionKeySnapshotIsConcurrentSafe(t *testing.T) {
	service := NewDomainService(nil, config.CustomDomainsConfig{})
	service.encryptionKey = make([]byte, 32)
	var group sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for iteration := 0; iteration < 200; iteration++ {
				if worker == 0 {
					key := make([]byte, 32)
					for index := range key {
						key[index] = byte(iteration%255 + 1)
					}
					if err := service.SetEncryptionKey(key, iteration+1); err != nil {
						t.Errorf("SetEncryptionKey: %v", err)
						return
					}
					continue
				}
				if key := service.encryptionKeySnapshot(); len(key) != 32 {
					t.Errorf("encryptionKeySnapshot() length = %d, want 32", len(key))
					return
				}
			}
		}(worker)
	}
	group.Wait()
}

// genSelfSignedPEM returns a valid self-signed cert/key PEM pair for host, so
// CertificateFor's tls.X509KeyPair parse succeeds in tests.
func genSelfSignedPEM(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// insertActiveSSLDomain inserts an active, SSL-enabled domain row with the given
// cert/key encrypted under testSSLKey, so CertificateFor resolves it.
func insertActiveSSLDomain(t *testing.T, st *store.Store, host string, certPEM, keyPEM []byte) {
	t.Helper()
	encCert, err := appcrypto.EncryptGCM(testSSLKey(), certPEM)
	if err != nil {
		t.Fatalf("encrypt cert: %v", err)
	}
	encKey, err := appcrypto.EncryptGCM(testSSLKey(), keyPEM)
	if err != nil {
		t.Fatalf("encrypt key: %v", err)
	}
	_, err = st.UsersDB.Exec(
		`INSERT INTO custom_domains
		 (owner_type, owner_id, domain, verification_status, verified_at, status,
		  ssl_status, ssl_enabled, ssl_cert_pem, ssl_key_pem, ssl_expires_at)
		 VALUES ('user', 1, ?, 'verified', ?, 'active', 'active', 1, ?, ?, ?)`,
		host, time.Now(), encCert, encKey, time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("insert active ssl domain %q: %v", host, err)
	}
}

// TestCertificateForReturnsDecryptedCert verifies CertificateFor loads,
// decrypts, parses, and memoises an active domain's certificate.
func TestCertificateForReturnsDecryptedCert(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	certPEM, keyPEM := genSelfSignedPEM(t, "cert.caslink.test")
	insertActiveSSLDomain(t, st, "cert.caslink.test", certPEM, keyPEM)

	cert, err := s.CertificateFor(context.Background(), "cert.caslink.test")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("expected a parsed certificate, got %v", cert)
	}

	// Second call must hit the in-memory cache and return the same pointer.
	cert2, err := s.CertificateFor(context.Background(), "cert.caslink.test")
	if err != nil {
		t.Fatalf("CertificateFor (cached): %v", err)
	}
	if cert2 != cert {
		t.Errorf("expected cached certificate pointer to be reused")
	}
}

// TestCertificateForCaseInsensitiveAndPort verifies SNI hosts with mixed case
// and a port still resolve (normalizeResolveHost strips them).
func TestCertificateForCaseInsensitiveAndPort(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	certPEM, keyPEM := genSelfSignedPEM(t, "case.caslink.test")
	insertActiveSSLDomain(t, st, "case.caslink.test", certPEM, keyPEM)

	cert, err := s.CertificateFor(context.Background(), "CASE.CASLINK.TEST:443")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	if cert == nil {
		t.Fatalf("expected certificate for case/port-normalised host")
	}
}

// TestCertificateForNoRowReturnsNil verifies an unknown host yields (nil, nil)
// so the caller falls through to the autocert manager.
func TestCertificateForNoRowReturnsNil(t *testing.T) {
	s, _ := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	cert, err := s.CertificateFor(context.Background(), "unknown.caslink.test")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	if cert != nil {
		t.Errorf("expected nil cert for unknown host, got %v", cert)
	}
}

// TestCertificateForPurgeEvictsCache verifies purgeCachedCert forces the next
// lookup to re-read from the database.
func TestCertificateForPurgeEvictsCache(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	certPEM, keyPEM := genSelfSignedPEM(t, "purge.caslink.test")
	insertActiveSSLDomain(t, st, "purge.caslink.test", certPEM, keyPEM)

	first, err := s.CertificateFor(context.Background(), "purge.caslink.test")
	if err != nil || first == nil {
		t.Fatalf("first CertificateFor: cert=%v err=%v", first, err)
	}

	s.purgeCachedCert("purge.caslink.test")

	second, err := s.CertificateFor(context.Background(), "purge.caslink.test")
	if err != nil || second == nil {
		t.Fatalf("second CertificateFor: cert=%v err=%v", second, err)
	}
	if second == first {
		t.Errorf("expected a freshly reloaded certificate pointer after purge")
	}
}

// TestCertificateForInactiveDomainReturnsNil verifies a verified-but-not-active
// SSL domain does not resolve a certificate.
func TestCertificateForInactiveDomainReturnsNil(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	insertVerifiedDomain(t, st, "user", 1, "inactive.caslink.test", false)

	cert, err := s.CertificateFor(context.Background(), "inactive.caslink.test")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	if cert != nil {
		t.Errorf("expected nil cert for non-active domain, got %v", cert)
	}
}

func TestCertificateForRequiresCurrentVerificationWebAndParentEligibility(t *testing.T) {
	for _, test := range []struct {
		name         string
		verification string
		status       string
		web          bool
	}{
		{name: "unverified", verification: "pending", status: "active", web: true},
		{name: "web disabled", verification: "verified", status: "active", web: false},
		{name: "suspended", verification: "verified", status: "suspended", web: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
			certPEM, keyPEM := genSelfSignedPEM(t, "eligible.caslink.test")
			encCert, err := appcrypto.EncryptGCM(testSSLKey(), certPEM)
			if err != nil {
				t.Fatal(err)
			}
			encKey, err := appcrypto.EncryptGCM(testSSLKey(), keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			_, err = st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status,web_enabled,ssl_status,ssl_enabled,ssl_cert_pem,ssl_key_pem) VALUES('user',1,'eligible.caslink.test',?,?,?,'active',1,?,?)`, test.verification, test.status, test.web, encCert, encKey)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := s.CertificateFor(context.Background(), "eligible.caslink.test")
			if err != nil || cert != nil {
				t.Fatalf("ineligible CertificateFor = (%v, %v), want nil", cert, err)
			}
		})
	}

	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	certPEM, keyPEM := genSelfSignedPEM(t, "child.caslink.test")
	encCert, err := appcrypto.EncryptGCM(testSSLKey(), certPEM)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := appcrypto.EncryptGCM(testSSLKey(), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status,cover_subdomains) VALUES('user',1,'caslink.test','verified','suspended',1)`)
	if err != nil {
		t.Fatal(err)
	}
	parentID, _ := parent.LastInsertId()
	_, err = st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,verification_status,status,web_enabled,ssl_status,ssl_enabled,ssl_cert_pem,ssl_key_pem) VALUES('user',1,'child.caslink.test',?,'verified','active',1,'active',1,?,?)`, parentID, encCert, encKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := s.CertificateFor(context.Background(), "child.caslink.test")
	if err != nil || cert != nil {
		t.Fatalf("covered child certificate with inactive parent = (%v, %v), want nil", cert, err)
	}
}

func TestIssueDNS01CertRejectsWebDisabledDomainBeforeIssuer(t *testing.T) {
	prov := "web-off-provider"
	registerTestProvider(prov)
	issuer := &acmedns.MockIssuer{}
	s, st := newSSLDomainService(t, issuer, nil)
	insertVerifiedDomain(t, st, "user", 1, "private.caslink.test", false)
	if _, err := st.UsersDB.Exec(`UPDATE custom_domains SET web_enabled=0,ssl_provider=?,ssl_challenge='dns-01',ssl_credentials='configured' WHERE domain='private.caslink.test'`, prov); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueDNS01Cert(context.Background(), "user", 1, "private.caslink.test"); !errors.Is(err, model.ErrDomainNotVerified) {
		t.Fatalf("IssueDNS01Cert error = %v, want ineligible domain", err)
	}
	if calls := issuer.Domains(); len(calls) != 0 {
		t.Fatalf("issuer calls = %v, want none", calls)
	}
}

// testSSLKey returns a deterministic 32-byte AES key for SSL credential tests.
func testSSLKey() []byte {
	k := make([]byte, appcrypto.KeySize)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

// insertVerifiedDomain inserts a verified, active domain row and returns its
// name, so the SSL issuance path (which requires verified+active) can run.
func insertVerifiedDomain(t *testing.T, st *store.Store, ownerType string, ownerID int64, domain string, wildcard bool) {
	t.Helper()
	_, err := st.UsersDB.Exec(
		`INSERT INTO custom_domains
		 (owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verified_at, status, ssl_status)
		 VALUES (?, ?, ?, 0, ?, 'verified', ?, 'active', 'none')`,
		ownerType, ownerID, domain, wildcard, time.Now())
	if err != nil {
		t.Fatalf("insert verified domain %q: %v", domain, err)
	}
}

// registerTestProvider registers a provider factory that requires an api_token.
func registerTestProvider(name string) {
	acmedns.RegisterProvider(name, func(creds map[string]string) (acmedns.DNSChallengeProvider, error) {
		if creds["api_token"] == "" {
			return nil, errors.New("missing api_token")
		}
		return acmedns.NewMockProvider(name), nil
	})
}

func newSSLDomainService(t *testing.T, issuer acmedns.Issuer, onChange func(string)) (*DomainService, *store.Store) {
	t.Helper()
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	s.EnableDNS01SSL(issuer, testSSLKey(), 1, "admin@caslink.test", true, onChange)
	return s, st
}

func TestSSLStatusForWildcardDNS01(t *testing.T) {
	prov := "status-wildcard-provider"
	registerTestProvider(prov)
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	insertVerifiedDomain(t, st, "user", 1, "*.caslink.test", true)
	ctx := context.Background()

	cd, err := s.getOwnedDomainByName(ctx, "user", 1, "*.caslink.test")
	if err != nil {
		t.Fatalf("load wildcard domain: %v", err)
	}
	status := s.SSLStatusFor(ctx, cd)
	if status.ChallengeType != "dns-01" || status.AutoManaged || status.Eligible {
		t.Fatalf("unconfigured wildcard SSL status = %+v, want DNS-01 and ineligible", status)
	}

	if err := s.SetDNSProvider(ctx, "user", 1, "*.caslink.test", prov, map[string]string{"api_token": "test-token"}); err != nil {
		t.Fatalf("configure DNS provider: %v", err)
	}
	cd, err = s.getOwnedDomainByName(ctx, "user", 1, "*.caslink.test")
	if err != nil {
		t.Fatalf("reload wildcard domain: %v", err)
	}
	status = s.SSLStatusFor(ctx, cd)
	if status.ChallengeType != "dns-01" || !status.AutoManaged || !status.Eligible {
		t.Fatalf("configured wildcard SSL status = %+v, want DNS-01 and eligible", status)
	}
}

func TestEnableDNS01SSLGuards(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	// nil issuer -> stays disabled
	s.EnableDNS01SSL(nil, testSSLKey(), 1, "a@b.com", true, nil)
	if s.sslConfigured() {
		t.Error("sslConfigured() true after nil issuer")
	}
	// wrong key length -> stays disabled
	s.EnableDNS01SSL(&acmedns.MockIssuer{}, []byte("short"), 1, "a@b.com", true, nil)
	if s.sslConfigured() {
		t.Error("sslConfigured() true after short key")
	}
	// valid -> enabled
	s.EnableDNS01SSL(&acmedns.MockIssuer{}, testSSLKey(), 1, "a@b.com", true, nil)
	if !s.sslConfigured() {
		t.Error("sslConfigured() false after valid enable")
	}
}

func TestSetDNSProviderStoresEncryptedCredentials(t *testing.T) {
	prov := "unit-set-provider"
	registerTestProvider(prov)
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	ctx := context.Background()

	creds := map[string]string{"api_token": "secret-value"}
	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", prov, creds); err != nil {
		t.Fatalf("SetDNSProvider: %v", err)
	}

	var storedProvider, storedCreds, challenge string
	err := st.UsersDB.QueryRow(
		`SELECT ssl_provider, ssl_credentials, ssl_challenge FROM custom_domains WHERE domain = ?`,
		"caslink.test").Scan(&storedProvider, &storedCreds, &challenge)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if storedProvider != prov {
		t.Errorf("stored provider = %q, want %q", storedProvider, prov)
	}
	if challenge != "dns-01" {
		t.Errorf("challenge = %q, want dns-01", challenge)
	}
	// Credentials must NOT be stored in plaintext.
	if storedCreds == "" || storedCreds == "secret-value" {
		t.Fatalf("credentials not encrypted: %q", storedCreds)
	}
	dec, err := appcrypto.DecryptGCM(testSSLKey(), storedCreds)
	if err != nil {
		t.Fatalf("decrypt stored creds: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(dec, &got); err != nil {
		t.Fatalf("unmarshal decrypted creds: %v", err)
	}
	if got["api_token"] != "secret-value" {
		t.Errorf("decrypted api_token = %q, want secret-value", got["api_token"])
	}
}

func TestSetDNSProviderErrors(t *testing.T) {
	prov := "unit-err-provider"
	registerTestProvider(prov)
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	ctx := context.Background()

	// Unknown provider -> ErrSSLProviderInvalid
	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", "no-such-provider", map[string]string{"api_token": "x"}); !errors.Is(err, model.ErrSSLProviderInvalid) {
		t.Errorf("unknown provider err = %v, want ErrSSLProviderInvalid", err)
	}
	// Bad credentials -> ErrSSLCredentialsInvalid
	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", prov, map[string]string{}); !errors.Is(err, model.ErrSSLCredentialsInvalid) {
		t.Errorf("bad creds err = %v, want ErrSSLCredentialsInvalid", err)
	}
	// Unknown domain -> ErrDomainNotFound
	if err := s.SetDNSProvider(ctx, "user", 1, "nope.caslink.test", prov, map[string]string{"api_token": "x"}); !errors.Is(err, model.ErrDomainNotFound) {
		t.Errorf("unknown domain err = %v, want ErrDomainNotFound", err)
	}
	// Cross-owner isolation: org 9 cannot touch user 1's domain.
	if err := s.SetDNSProvider(ctx, "org", 9, "caslink.test", prov, map[string]string{"api_token": "x"}); !errors.Is(err, model.ErrDomainNotFound) {
		t.Errorf("cross-owner err = %v, want ErrDomainNotFound", err)
	}
}

func TestSetDNSProviderRequiresSSLConfigured(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	if err := s.SetDNSProvider(context.Background(), "user", 1, "caslink.test", "x", nil); !errors.Is(err, model.ErrSSLNotConfigured) {
		t.Errorf("err = %v, want ErrSSLNotConfigured", err)
	}
}

func TestRenewExpiringDNSCertificates(t *testing.T) {
	prov := "renewal-provider"
	registerTestProvider(prov)
	notAfter := time.Now().Add(90 * 24 * time.Hour)
	issuer := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM: []byte("CERT"), KeyPEM: []byte("KEY"), NotAfter: notAfter,
	}}
	s, st := newSSLDomainService(t, issuer, nil)
	insertVerifiedDomain(t, st, "user", 7, "renew.caslink.test", false)
	ctx := context.Background()
	if err := s.SetDNSProvider(ctx, "user", 7, "renew.caslink.test", prov, map[string]string{"api_token": "test-token"}); err != nil {
		t.Fatalf("SetDNSProvider: %v", err)
	}
	if _, err := s.IssueDNS01Cert(ctx, "user", 7, "renew.caslink.test"); err != nil {
		t.Fatalf("initial IssueDNS01Cert: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx,
		`UPDATE custom_domains SET ssl_expires_at = ? WHERE domain = ?`, time.Now().Add(20*24*time.Hour), "renew.caslink.test"); err != nil {
		t.Fatalf("expire certificate soon: %v", err)
	}

	if err := s.RenewExpiringDNSCertificates(ctx); err != nil {
		t.Fatalf("RenewExpiringDNSCertificates: %v", err)
	}
	if got := issuer.Domains(); len(got) != 1 || got[0] != "renew.caslink.test" {
		t.Fatalf("renewed domains = %v, want the expiring domain", got)
	}
	var expiry time.Time
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT ssl_expires_at FROM custom_domains WHERE domain = ?`, "renew.caslink.test").Scan(&expiry); err != nil {
		t.Fatalf("read renewed expiry: %v", err)
	}
	if !expiry.After(time.Now().Add(80 * 24 * time.Hour)) {
		t.Fatalf("renewed expiry = %s, want a renewed certificate", expiry)
	}
}

func TestIssueDNS01CertSuccess(t *testing.T) {
	prov := "unit-issue-provider"
	registerTestProvider(prov)
	notAfter := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)
	mock := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM:  []byte("CERTIFICATE-DATA"),
		KeyPEM:   []byte("PRIVATE-KEY-DATA"),
		NotAfter: notAfter,
	}}
	var changed string
	s, st := newSSLDomainService(t, mock, func(host string) { changed = host })
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	ctx := context.Background()

	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", prov, map[string]string{"api_token": "x"}); err != nil {
		t.Fatalf("SetDNSProvider: %v", err)
	}

	cd, err := s.IssueDNS01Cert(ctx, "user", 1, "caslink.test")
	if err != nil {
		t.Fatalf("IssueDNS01Cert: %v", err)
	}
	if cd.SSLStatus != "active" || !cd.SSLEnabled {
		t.Errorf("status=%q enabled=%v, want active/true", cd.SSLStatus, cd.SSLEnabled)
	}
	if changed != "caslink.test" {
		t.Errorf("onCertChange host = %q, want caslink.test", changed)
	}
	if d := mock.Domains(); len(d) != 1 || d[0] != "caslink.test" {
		t.Errorf("issuer called with %v, want [caslink.test]", d)
	}

	// Cert and key must be stored encrypted, not plaintext.
	var certEnc, keyEnc, status, lastErr string
	var enabled int
	var issuedAt, expiresAt time.Time
	err = st.UsersDB.QueryRow(
		`SELECT ssl_cert_pem, ssl_key_pem, ssl_status, ssl_enabled, ssl_last_error, ssl_issued_at, ssl_expires_at
		 FROM custom_domains WHERE domain = ?`, "caslink.test").
		Scan(&certEnc, &keyEnc, &status, &enabled, &lastErr, &issuedAt, &expiresAt)
	if err != nil {
		t.Fatalf("read back cert: %v", err)
	}
	if certEnc == "CERTIFICATE-DATA" || keyEnc == "PRIVATE-KEY-DATA" {
		t.Fatal("cert/key stored in plaintext")
	}
	if status != "active" || enabled != 1 {
		t.Errorf("db status=%q enabled=%d", status, enabled)
	}
	if lastErr != "" {
		t.Errorf("ssl_last_error = %q, want empty", lastErr)
	}
	decCert, err := appcrypto.DecryptGCM(testSSLKey(), certEnc)
	if err != nil || string(decCert) != "CERTIFICATE-DATA" {
		t.Errorf("decrypt cert = %q err %v", decCert, err)
	}
	decKey, err := appcrypto.DecryptGCM(testSSLKey(), keyEnc)
	if err != nil || string(decKey) != "PRIVATE-KEY-DATA" {
		t.Errorf("decrypt key = %q err %v", decKey, err)
	}
	if !expiresAt.Equal(notAfter) {
		t.Errorf("ssl_expires_at = %v, want %v", expiresAt, notAfter)
	}
}

func TestIssueDNS01CertWildcardSAN(t *testing.T) {
	prov := "unit-wildcard-provider"
	registerTestProvider(prov)
	mock := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM: []byte("c"), KeyPEM: []byte("k"), NotAfter: time.Now().Add(time.Hour),
	}}
	s, st := newSSLDomainService(t, mock, nil)
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", true)
	ctx := context.Background()
	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", prov, map[string]string{"api_token": "x"}); err != nil {
		t.Fatalf("SetDNSProvider: %v", err)
	}
	if _, err := s.IssueDNS01Cert(ctx, "user", 1, "caslink.test"); err != nil {
		t.Fatalf("IssueDNS01Cert: %v", err)
	}
	d := mock.Domains()
	if len(d) != 2 || d[0] != "caslink.test" || d[1] != "*.caslink.test" {
		t.Errorf("wildcard SAN = %v, want [caslink.test *.caslink.test]", d)
	}
}

func TestDomainSSLGraceReadsReencryptFields(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{}, nil)
	ctx := context.Background()
	if _, err := st.ServerDB.ExecContext(ctx, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	insertVerifiedDomain(t, st, "user", 1, "grace.caslink.test", false)
	previous := bytes.Repeat([]byte{0x42}, appcrypto.KeySize)
	current := testSSLKey()
	w, err := appcrypto.EncryptGCM(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+w, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEncryptionKey(current, 2); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{"ssl_credentials": `{"api_token":"old"}`, "ssl_cert_pem": "old certificate", "ssl_key_pem": "old private key"}
	for column, value := range values {
		ciphertext, err := appcrypto.EncryptGCM(previous, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.UsersDB.ExecContext(ctx, `UPDATE custom_domains SET `+column+`=? WHERE domain='grace.caslink.test'`, ciphertext); err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM custom_domains WHERE domain='grace.caslink.test'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		plain, err := s.decryptDomainSSLValue(ctx, id, column, ciphertext)
		if err != nil || string(plain) != value {
			t.Fatalf("grace read for %s = %q, %v", column, plain, err)
		}
		var migrated string
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT `+column+` FROM custom_domains WHERE id=?`, id).Scan(&migrated); err != nil {
			t.Fatal(err)
		}
		if migrated == ciphertext {
			t.Errorf("%s was not re-encrypted after grace read", column)
		}
		decrypted, err := appcrypto.DecryptGCM(current, migrated)
		if err != nil || string(decrypted) != value {
			t.Errorf("%s is not encrypted under the current key: %q, %v", column, decrypted, err)
		}
	}
}

func TestIssueDNS01CertIssuerFailureRecorded(t *testing.T) {
	prov := "unit-fail-provider"
	registerTestProvider(prov)
	mock := &acmedns.MockIssuer{Err: errors.New("dns propagation timeout")}
	s, st := newSSLDomainService(t, mock, nil)
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	ctx := context.Background()
	if err := s.SetDNSProvider(ctx, "user", 1, "caslink.test", prov, map[string]string{"api_token": "x"}); err != nil {
		t.Fatalf("SetDNSProvider: %v", err)
	}

	_, err := s.IssueDNS01Cert(ctx, "user", 1, "caslink.test")
	if !errors.Is(err, model.ErrSSLIssuanceFailed) {
		t.Errorf("err = %v, want ErrSSLIssuanceFailed", err)
	}

	var status, lastErr string
	if err := st.UsersDB.QueryRow(
		`SELECT ssl_status, ssl_last_error FROM custom_domains WHERE domain = ?`, "caslink.test").
		Scan(&status, &lastErr); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if status != "error" {
		t.Errorf("ssl_status = %q, want error", status)
	}
	if lastErr == "" {
		t.Error("ssl_last_error not recorded")
	}
}

func TestIssueDNS01CertRequiresVerified(t *testing.T) {
	prov := "unit-unverified-provider"
	registerTestProvider(prov)
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{Result: &acmedns.CertResult{NotAfter: time.Now()}}, nil)
	// Insert a pending (unverified) domain directly.
	if _, err := st.UsersDB.Exec(
		`INSERT INTO custom_domains (owner_type, owner_id, domain, verification_status, status, ssl_status, ssl_provider, ssl_credentials, ssl_challenge)
		 VALUES ('user', 1, 'caslink.test', 'pending', 'pending', 'none', ?, ?, 'dns-01')`,
		prov, "enc"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := s.IssueDNS01Cert(context.Background(), "user", 1, "caslink.test"); !errors.Is(err, model.ErrDomainNotVerified) {
		t.Errorf("err = %v, want ErrDomainNotVerified", err)
	}
}

func TestIssueDNS01CertRequiresProvider(t *testing.T) {
	s, st := newSSLDomainService(t, &acmedns.MockIssuer{Result: &acmedns.CertResult{NotAfter: time.Now()}}, nil)
	insertVerifiedDomain(t, st, "user", 1, "caslink.test", false)
	// No SetDNSProvider call -> no provider configured.
	if _, err := s.IssueDNS01Cert(context.Background(), "user", 1, "caslink.test"); !errors.Is(err, model.ErrSSLNotConfigured) {
		t.Errorf("err = %v, want ErrSSLNotConfigured", err)
	}
}
