package ssl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestLegoAccountKeyPersistsPrivately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.key")
	first, err := loadOrCreateLegoAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateLegoAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	firstPublic, err := x509.MarshalPKIXPublicKey(first.Public())
	if err != nil {
		t.Fatal(err)
	}
	secondPublic, err := x509.MarshalPKIXPublicKey(second.Public())
	if err != nil {
		t.Fatal(err)
	}
	if string(firstPublic) != string(secondPublic) {
		t.Fatal("ACME account key changed between loads")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("account key mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestDNSProviderMissingVariablesAreSortedAndSanitized(t *testing.T) {
	got := DNSProviderMissingVariables(errors.New("provider: some credentials information are missing: ZONE_TOKEN,ZONE_USER"))
	want := []string{"ZONE_TOKEN", "ZONE_USER"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DNSProviderMissingVariables() = %#v, want %#v", got, want)
	}
	if got := DNSProviderMissingVariables(errors.New("provider rejected secret SUPERSECRET")); len(got) != 0 {
		t.Fatalf("DNSProviderMissingVariables leaked arbitrary error tokens: %#v", got)
	}
}

func TestACMEDirectoryURLSelectsStagingDirectory(t *testing.T) {
	staging := ACMEDirectoryURL(true)
	production := ACMEDirectoryURL(false)
	if staging != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Fatalf("staging directory = %q", staging)
	}
	if production == "" || production == staging {
		t.Fatalf("production directory = %q, want a non-empty production endpoint", production)
	}
}

func TestSaveDNSCertificateUsesPrivateConfigPath(t *testing.T) {
	dir := t.TempDir()
	if err := saveDNSCertificate(dir, "example.com", []byte("certificate"), []byte("private-key")); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "ssl", "letsencrypt", "example.com", "privkey.pem")
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("certificate key mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
	if err := saveDNSCertificate(dir, "../../outside", nil, nil); err == nil {
		t.Fatal("certificate path traversal was accepted")
	}
}

func TestSaveTLSCertificatePersistsDiscoverableAppCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	dir := t.TempDir()
	if err := SaveTLSCertificate(dir, "example.com", cert); err != nil {
		t.Fatal(err)
	}
	discovered, ok := DiscoverCertificate("example.com", dir)
	if !ok || discovered.Source != SourceApp {
		t.Fatalf("saved certificate discovery = (%v, %v), want app-managed certificate", discovered, ok)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "ssl", "letsencrypt", "example.com", "privkey.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("persisted certificate key mode = %v, err = %v; want 0600", keyInfo.Mode().Perm(), err)
	}
}

func TestConcurrentCertificateReplacementKeepsDiscoverableKeyPair(t *testing.T) {
	makeCertificate := func(serial int64) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "example.com"},
			DNSNames:     []string{"example.com"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	dir := t.TempDir()
	certificates := []tls.Certificate{makeCertificate(1), makeCertificate(2)}
	if err := SaveTLSCertificate(dir, "example.com", certificates[0]); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	errors := make(chan error, 80)
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			for j := 0; j < 20; j++ {
				if index%2 == 0 {
					if err := SaveTLSCertificate(dir, "example.com", certificates[(index+j)%len(certificates)]); err != nil {
						errors <- err
						return
					}
					continue
				}
				discovered, ok := DiscoverCertificate("example.com", dir)
				if !ok || discovered.Source != SourceApp {
					errors <- fmt.Errorf("certificate was not discoverable during replacement")
					return
				}
				if _, err := LoadCertificate(discovered.CertPath, discovered.KeyPath); err != nil {
					errors <- fmt.Errorf("certificate pair did not load during replacement: %w", err)
					return
				}
			}
		}(i)
	}
	workers.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}
