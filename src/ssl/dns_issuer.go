package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
)

type legoAccount struct {
	email        string
	stateEmail   string
	registration *acme.ExtendedAccount
	key          crypto.Signer
}

func (a *legoAccount) GetEmail() string                       { return a.email }
func (a *legoAccount) GetRegistration() *acme.ExtendedAccount { return a.registration }
func (a *legoAccount) GetPrivateKey() crypto.Signer           { return a.key }

type legoAccountState struct {
	Email        string                `json:"email"`
	Registration *acme.ExtendedAccount `json:"registration,omitempty"`
}

func IssueDNSCertificate(ctx context.Context, configDir, email string, staging bool, providerName string, credentials map[string]string, domains ...string) (*tls.Certificate, error) {
	if len(domains) == 0 {
		return nil, errors.New("DNS certificate requires at least one domain")
	}
	provider, err := NewDNSProvider(providerName, credentials)
	if err != nil {
		missing := DNSProviderMissingVariables(err)
		if len(missing) > 0 {
			return nil, fmt.Errorf("DNS provider credentials are missing variables: %s", strings.Join(missing, ","))
		}
		return nil, errors.New("DNS provider initialization failed")
	}
	account, statePath, keyPath, err := loadLegoAccount(configDir, email, staging)
	if err != nil {
		return nil, err
	}
	clientConfig := lego.NewConfig(account)
	clientConfig.CADirURL = ACMEDirectoryURL(staging)
	client, err := lego.NewClient(clientConfig)
	if err != nil {
		return nil, fmt.Errorf("create ACME client: %w", err)
	}
	if err := client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, fmt.Errorf("configure DNS challenge: %w", err)
	}
	if account.registration == nil {
		account.registration, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register ACME account: %w", err)
		}
	} else if account.stateEmail != email {
		account.registration, err = client.Registration.UpdateRegistration(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("update ACME account contact: %w", err)
		}
	}
	if account.stateEmail != email || account.registration != nil {
		if err := saveLegoAccount(statePath, keyPath, account); err != nil {
			return nil, fmt.Errorf("save ACME account: %w", err)
		}
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return nil, errors.New("ACME DNS certificate issuance failed")
	}
	result, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	if result.Leaf == nil && len(result.Certificate) > 0 {
		result.Leaf, err = x509.ParseCertificate(result.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse issued certificate leaf: %w", err)
		}
	}
	if result.Leaf == nil {
		return nil, errors.New("issued certificate has no leaf")
	}
	for _, domain := range domains {
		if err := saveDNSCertificate(configDir, domain, resource.Certificate, resource.PrivateKey); err != nil {
			return nil, fmt.Errorf("persist issued certificate: %w", err)
		}
	}
	return &result, nil
}

// IssueChallengeCertificate obtains an app-managed certificate through an
// HTTP-01 or TLS-ALPN-01 provider attached to the server's existing listeners.
func IssueChallengeCertificate(ctx context.Context, configDir, email string, staging bool, challengeType string, provider challenge.Provider, domains ...string) (*tls.Certificate, error) {
	if len(domains) == 0 {
		return nil, errors.New("certificate issuance requires at least one domain")
	}
	if provider == nil {
		return nil, errors.New("ACME challenge provider is required")
	}
	account, statePath, keyPath, err := loadLegoAccount(configDir, email, staging)
	if err != nil {
		return nil, err
	}
	clientConfig := lego.NewConfig(account)
	clientConfig.CADirURL = ACMEDirectoryURL(staging)
	client, err := lego.NewClient(clientConfig)
	if err != nil {
		return nil, fmt.Errorf("create ACME client: %w", err)
	}
	switch challengeType {
	case "http-01":
		err = client.Challenge.SetHTTP01Provider(provider)
	case "tls-alpn-01":
		err = client.Challenge.SetTLSALPN01Provider(provider)
	default:
		return nil, fmt.Errorf("unsupported ACME challenge type %q", challengeType)
	}
	if err != nil {
		return nil, fmt.Errorf("configure ACME challenge: %w", err)
	}
	if account.registration == nil {
		account.registration, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register ACME account: %w", err)
		}
	} else if account.stateEmail != email {
		account.registration, err = client.Registration.UpdateRegistration(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("update ACME account contact: %w", err)
		}
	}
	if err := saveLegoAccount(statePath, keyPath, account); err != nil {
		return nil, fmt.Errorf("save ACME account: %w", err)
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("ACME %s certificate issuance failed", challengeType)
	}
	result, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	if result.Leaf == nil && len(result.Certificate) > 0 {
		result.Leaf, err = x509.ParseCertificate(result.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse issued certificate leaf: %w", err)
		}
	}
	if result.Leaf == nil {
		return nil, errors.New("issued certificate has no leaf")
	}
	for _, domain := range domains {
		if err := saveDNSCertificate(configDir, domain, resource.Certificate, resource.PrivateKey); err != nil {
			return nil, fmt.Errorf("persist issued certificate: %w", err)
		}
	}
	return &result, nil
}

func loadLegoAccount(configDir, email string, staging bool) (*legoAccount, string, string, error) {
	caName := "production"
	if staging {
		caName = "staging"
	}
	dir := filepath.Join(configDir, "ssl", "letsencrypt", ".account", caName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", "", err
	}
	statePath := filepath.Join(dir, "account.json")
	keyPath := filepath.Join(dir, "account.key")
	key, err := loadOrCreateLegoAccountKey(keyPath)
	if err != nil {
		return nil, "", "", err
	}
	account := &legoAccount{email: email, key: key}
	if info, err := os.Lstat(statePath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, "", "", errors.New("ACME account state is not a regular file")
		}
		if err := os.Chmod(statePath, 0600); err != nil {
			return nil, "", "", err
		}
		data, err := os.ReadFile(statePath)
		if err != nil {
			return nil, "", "", err
		}
		var state legoAccountState
		if err := json.Unmarshal(data, &state); err != nil {
			return nil, "", "", errors.New("ACME account state is invalid")
		}
		account.stateEmail = state.Email
		account.registration = state.Registration
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", "", err
	}
	return account, statePath, keyPath, nil
}

func loadOrCreateLegoAccountKey(path string) (crypto.Signer, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("ACME account key is not a regular file")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("ACME account key is invalid")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("ACME account key is invalid")
		}
		key, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, errors.New("ACME account key is not a signer")
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeLegoPrivateFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})); err != nil {
		return nil, err
	}
	return key, nil
}

func saveLegoAccount(statePath, keyPath string, account *legoAccount) error {
	state := legoAccountState{Email: account.email, Registration: account.registration}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := writeLegoPrivateFile(statePath, data); err != nil {
		return err
	}
	return os.Chmod(keyPath, 0600)
}

func saveDNSCertificate(configDir, domain string, certPEM, keyPEM []byte) error {
	appCertificateFilesMu.Lock()
	defer appCertificateFilesMu.Unlock()
	domain = strings.TrimPrefix(strings.TrimSpace(domain), "*.")
	if domain == "" || filepath.Base(domain) != domain || strings.ContainsAny(domain, `/\\`) || strings.Contains(domain, "..") {
		return errors.New("invalid certificate domain path")
	}
	dir := filepath.Join(configDir, "ssl", "letsencrypt", domain)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeLegoPrivateFile(filepath.Join(dir, "fullchain.pem"), certPEM); err != nil {
		return err
	}
	return writeLegoPrivateFile(filepath.Join(dir, "privkey.pem"), keyPEM)
}

// SaveTLSCertificate persists an app-managed ACME certificate in the standard
// certificate directory so startup discovery and the renewal task share it.
func SaveTLSCertificate(configDir, domain string, cert tls.Certificate) error {
	if len(cert.Certificate) == 0 {
		return errors.New("certificate chain is empty")
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("certificate private key is not a signer")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal certificate private key: %w", err)
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return saveDNSCertificate(configDir, domain, chain, privateKey)
}

func writeLegoPrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".acme-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func ACMEDirectoryURL(staging bool) string {
	if staging {
		return "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	return lego.DirectoryURLLetsEncrypt
}

var _ registration.User = (*legoAccount)(nil)
