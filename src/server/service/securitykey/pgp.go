package securitykey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/httpretry"
)

const (
	publicKeyFile  = "pgp.pub.asc"
	privateKeyFile = "pgp.priv.asc.enc"
	stagedPublic   = "pgp.pub.asc.new"
	stagedPrivate  = "pgp.priv.asc.enc.new"
	retiredPrivate = "pgp.priv.old.asc.enc"
	keyLifetime    = 2 * 365 * 24 * time.Hour
)

// KeyMetadata is safe to show in the authenticated security panel and is
// persisted separately from the public/private key material.
type KeyMetadata struct {
	Fingerprint   string     `json:"fingerprint"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	LastRotatedAt *time.Time `json:"last_rotated_at,omitempty"`
}

// Manager stores key material outside the database and encrypts private
// material with a key derived from the installation secret.
type Manager struct {
	mu        sync.Mutex
	dir       string
	secret    []byte
	publisher *KeyserverPublisher
}

func NewManager(configDir string, installationSecret []byte, publisher *KeyserverPublisher) (*Manager, error) {
	if strings.TrimSpace(configDir) == "" || len(installationSecret) < 32 {
		return nil, errors.New("configuration directory and 32-byte installation secret are required")
	}
	dir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create security key directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("secure security key directory: %w", err)
	}
	return &Manager{dir: dir, secret: append([]byte(nil), installationSecret...), publisher: publisher}, nil
}

// Generate creates an Ed25519 signing key with its Curve25519 encryption
// subkey, persists it atomically, and publishes the public key when configured.
func (m *Manager) Generate(ctx context.Context, identity string) (KeyMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(identity) == "" {
		return KeyMetadata{}, errors.New("security key identity is required")
	}
	if _, err := os.Stat(filepath.Join(m.dir, publicKeyFile)); err == nil {
		return KeyMetadata{}, errors.New("a security keypair already exists; rotate it instead")
	} else if !errors.Is(err, os.ErrNotExist) {
		return KeyMetadata{}, err
	}
	created := time.Now().UTC().Truncate(time.Second)
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, KeyLifetimeSecs: uint32(keyLifetime.Seconds()), Time: func() time.Time { return created }}
	name, email, err := parseIdentity(identity)
	if err != nil {
		return KeyMetadata{}, err
	}
	entity, err := openpgp.NewEntity(name, "", email, config)
	if err != nil {
		return KeyMetadata{}, fmt.Errorf("generate OpenPGP keypair: %w", err)
	}
	private, err := armorEntity(entity, true)
	if err != nil {
		return KeyMetadata{}, err
	}
	public, err := armorEntity(entity, false)
	if err != nil {
		return KeyMetadata{}, err
	}
	sealed, err := appcrypto.EncryptGCM(m.derivedKey(), private)
	if err != nil {
		return KeyMetadata{}, fmt.Errorf("encrypt OpenPGP private key: %w", err)
	}
	if err = m.writeStaged(public, []byte(sealed)); err != nil {
		return KeyMetadata{}, err
	}
	if err = os.Rename(filepath.Join(m.dir, stagedPrivate), filepath.Join(m.dir, privateKeyFile)); err != nil {
		_ = os.Remove(filepath.Join(m.dir, stagedPublic))
		_ = os.Remove(filepath.Join(m.dir, stagedPrivate))
		return KeyMetadata{}, fmt.Errorf("activate encrypted OpenPGP private key: %w", err)
	}
	if err = os.Rename(filepath.Join(m.dir, stagedPublic), filepath.Join(m.dir, publicKeyFile)); err != nil {
		return KeyMetadata{}, fmt.Errorf("activate OpenPGP public key: %w", err)
	}
	fingerprint := hex.EncodeToString(entity.PrimaryKey.Fingerprint[:])
	meta := KeyMetadata{Fingerprint: strings.ToUpper(fingerprint), CreatedAt: created, ExpiresAt: created.Add(keyLifetime)}
	if m.publisher != nil {
		_ = m.publisher.Publish(ctx, meta.Fingerprint, string(public))
	}
	return meta, nil
}

// Rotate stages a replacement key, commits the fingerprint and report-body
// rewrite through commit, then swaps active files and publishes the new key.
// The callback runs before the point of no return and must perform only its DB
// transaction; it receives the transform for retained PGP report bodies.
func (m *Manager) Rotate(ctx context.Context, identity string, commit func(KeyMetadata, func(string) (string, error)) error) (KeyMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if commit == nil {
		return KeyMetadata{}, errors.New("key rotation database commit is required")
	}
	old, err := m.privateEntity()
	if err != nil {
		return KeyMetadata{}, fmt.Errorf("load current private key for rotation: %w", err)
	}
	if strings.TrimSpace(identity) == "" {
		return KeyMetadata{}, errors.New("security key identity is required")
	}
	created := time.Now().UTC().Truncate(time.Second)
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, KeyLifetimeSecs: uint32(keyLifetime.Seconds()), Time: func() time.Time { return created }}
	name, email, err := parseIdentity(identity)
	if err != nil {
		return KeyMetadata{}, err
	}
	next, err := openpgp.NewEntity(name, "", email, config)
	if err != nil {
		return KeyMetadata{}, fmt.Errorf("generate replacement OpenPGP keypair: %w", err)
	}
	if err := signRotatedPublicKey(old, next, config, created); err != nil {
		return KeyMetadata{}, fmt.Errorf("sign replacement OpenPGP public key: %w", err)
	}
	private, err := armorEntity(next, true)
	if err != nil {
		return KeyMetadata{}, err
	}
	public, err := armorEntity(next, false)
	if err != nil {
		return KeyMetadata{}, err
	}
	sealed, err := appcrypto.EncryptGCM(m.derivedKey(), private)
	if err != nil {
		return KeyMetadata{}, fmt.Errorf("encrypt replacement OpenPGP private key: %w", err)
	}
	if err := m.writeStaged(public, []byte(sealed)); err != nil {
		return KeyMetadata{}, err
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(next.PrimaryKey.Fingerprint[:]))
	rotatedAt := created
	meta := KeyMetadata{Fingerprint: fingerprint, CreatedAt: created, ExpiresAt: created.Add(keyLifetime), LastRotatedAt: &rotatedAt}
	transform := func(ciphertext string) (string, error) {
		plain, err := decryptWithEntity(old, ciphertext)
		if err != nil {
			return "", err
		}
		return encryptWithEntity(next, plain)
	}
	if err := commit(meta, transform); err != nil {
		_ = os.Remove(filepath.Join(m.dir, stagedPublic))
		_ = os.Remove(filepath.Join(m.dir, stagedPrivate))
		return KeyMetadata{}, err
	}
	oldPath := filepath.Join(m.dir, privateKeyFile)
	if err := m.retireCurrentPrivate(oldPath); err != nil {
		return KeyMetadata{}, fmt.Errorf("retire previous OpenPGP private key after metadata commit: %w", err)
	}
	if err := os.Rename(filepath.Join(m.dir, stagedPrivate), oldPath); err != nil {
		return KeyMetadata{}, fmt.Errorf("activate replacement OpenPGP private key: %w", err)
	}
	if err := os.Rename(filepath.Join(m.dir, stagedPublic), filepath.Join(m.dir, publicKeyFile)); err != nil {
		return KeyMetadata{}, fmt.Errorf("activate replacement OpenPGP public key: %w", err)
	}
	if m.publisher != nil {
		_ = m.publisher.Publish(ctx, meta.Fingerprint, string(public))
	}
	return meta, nil
}

func signRotatedPublicKey(old, next *openpgp.Entity, config *packet.Config, created time.Time) error {
	signature := &packet.Signature{SigType: packet.SigTypeDirectSignature, PubKeyAlgo: old.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA256, CreationTime: created}
	if err := signature.SignKey(next.PrimaryKey, old.PrivateKey, config); err != nil {
		return err
	}
	next.DirectSignatures = append(next.DirectSignatures, packet.NewVerifiableSig(signature))
	return nil
}

// RecoverStagedRotation completes or discards staged files using the DB's
// committed fingerprint as the rotation marker. It must run before accepting
// security-report submissions.
func (m *Manager) RecoverStagedRotation(committedFingerprint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	stagedPublicPath := filepath.Join(m.dir, stagedPublic)
	stagedPrivatePath := filepath.Join(m.dir, stagedPrivate)
	public, err := os.ReadFile(stagedPublicPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(entities) != 1 {
		return errors.New("staged OpenPGP public key is invalid")
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:]))
	if fingerprint != strings.ToUpper(strings.TrimSpace(committedFingerprint)) {
		_ = os.Remove(stagedPublicPath)
		_ = os.Remove(stagedPrivatePath)
		return nil
	}
	privatePath := filepath.Join(m.dir, privateKeyFile)
	if _, err := os.Stat(stagedPrivatePath); err == nil {
		if _, activeErr := os.Stat(privatePath); activeErr == nil {
			if err := m.retireCurrentPrivate(privatePath); err != nil {
				return err
			}
		} else if errors.Is(activeErr, os.ErrNotExist) {
			retiredPath := filepath.Join(m.dir, retiredPrivate)
			if _, retiredErr := os.Stat(retiredPath); retiredErr == nil {
				now := time.Now()
				if err := os.Chtimes(retiredPath, now, now); err != nil {
					return err
				}
			} else if !errors.Is(retiredErr, os.ErrNotExist) {
				return retiredErr
			}
		} else {
			return activeErr
		}
		if err := os.Rename(stagedPrivatePath, privatePath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(stagedPublicPath, filepath.Join(m.dir, publicKeyFile))
}

func (m *Manager) retireCurrentPrivate(privatePath string) error {
	retiredPath := filepath.Join(m.dir, retiredPrivate)
	if err := os.Rename(privatePath, retiredPath); err != nil {
		return err
	}
	now := time.Now()
	return os.Chtimes(retiredPath, now, now)
}

// PublicKey returns the currently published ASCII-armored public key.
func (m *Manager) PublicKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, publicKeyFile))
	if err != nil {
		return nil, err
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data)); err != nil {
		return nil, errors.New("stored OpenPGP public key is invalid")
	}
	return data, nil
}

// CurrentMetadata derives safe public-key metadata from the active public key.
func (m *Manager) CurrentMetadata() (KeyMetadata, bool, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, publicKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return KeyMetadata{}, false, nil
	}
	if err != nil {
		return KeyMetadata{}, false, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 {
		return KeyMetadata{}, false, errors.New("stored OpenPGP public key is invalid")
	}
	entity := entities[0]
	created := entity.PrimaryKey.CreationTime.UTC()
	return KeyMetadata{Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:])), CreatedAt: created, ExpiresAt: keyExpiry(entity)}, true, nil
}

// PublishCurrent republishes the active public key to configured keyservers.
func (m *Manager) PublishCurrent(ctx context.Context, fingerprint string) error {
	if m.publisher == nil {
		return errors.New("keyserver publication is not configured")
	}
	key, err := m.PublicKey()
	if err != nil {
		return err
	}
	return m.publisher.Publish(ctx, fingerprint, string(key))
}

// PublishedKeyservers reports keyservers with a successful submission record.
func (m *Manager) PublishedKeyservers(fingerprint string) []string {
	if m.publisher == nil {
		return nil
	}
	return m.publisher.PublishedHosts(fingerprint)
}

// PublicationRecords returns successful keyserver submissions with timestamps.
func (m *Manager) PublicationRecords(fingerprint string) []Publication {
	if m.publisher == nil {
		return nil
	}
	return m.publisher.Publications(fingerprint)
}

// ExportPrivate returns decrypted ASCII-armored private material for a
// sensitive, re-authenticated admin download.
func (m *Manager) ExportPrivate() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entity, err := m.privateEntity()
	if err != nil {
		return nil, err
	}
	return armorEntity(entity, true)
}

// ImportPrivate validates and installs an uploaded private key when no active
// key exists. Mismatched identities require an explicit override.
func (m *Manager) ImportPrivate(ctx context.Context, armored []byte, passphrase, expectedIdentity string, overrideMismatch bool) (KeyMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := os.Stat(filepath.Join(m.dir, publicKeyFile)); err == nil {
		return KeyMetadata{}, errors.New("a keypair already exists; use rotation")
	} else if !errors.Is(err, os.ErrNotExist) {
		return KeyMetadata{}, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return KeyMetadata{}, errors.New("uploaded OpenPGP private key is invalid")
	}
	entity := entities[0]
	if entity.PrivateKey == nil {
		return KeyMetadata{}, errors.New("uploaded key has no private primary key")
	}
	if entity.PrivateKey.Encrypted {
		if err := entity.PrivateKey.Decrypt([]byte(passphrase)); err != nil {
			return KeyMetadata{}, errors.New("uploaded private key passphrase is invalid")
		}
	}
	for i := range entity.Subkeys {
		if entity.Subkeys[i].PrivateKey == nil {
			continue
		}
		if entity.Subkeys[i].PrivateKey.Encrypted {
			if err := entity.Subkeys[i].PrivateKey.Decrypt([]byte(passphrase)); err != nil {
				return KeyMetadata{}, errors.New("uploaded private key passphrase is invalid")
			}
		}
	}
	if !identityMatches(entity, expectedIdentity) && !overrideMismatch {
		return KeyMetadata{}, ErrIdentityMismatch
	}
	private, err := armorEntity(entity, true)
	if err != nil {
		return KeyMetadata{}, err
	}
	public, err := armorEntity(entity, false)
	if err != nil {
		return KeyMetadata{}, err
	}
	sealed, err := appcrypto.EncryptGCM(m.derivedKey(), private)
	if err != nil {
		return KeyMetadata{}, err
	}
	if err := m.writeStaged(public, []byte(sealed)); err != nil {
		return KeyMetadata{}, err
	}
	if err := os.Rename(filepath.Join(m.dir, stagedPrivate), filepath.Join(m.dir, privateKeyFile)); err != nil {
		return KeyMetadata{}, err
	}
	if err := os.Rename(filepath.Join(m.dir, stagedPublic), filepath.Join(m.dir, publicKeyFile)); err != nil {
		return KeyMetadata{}, err
	}
	created := entity.PrimaryKey.CreationTime.UTC()
	meta := KeyMetadata{Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:])), CreatedAt: created, ExpiresAt: keyExpiry(entity)}
	if m.publisher != nil {
		_ = m.publisher.Publish(ctx, meta.Fingerprint, string(public))
	}
	return meta, nil
}

func keyExpiry(entity *openpgp.Entity) time.Time {
	var latest *packet.Signature
	for _, identity := range entity.Identities {
		for _, certification := range identity.SelfCertifications {
			signature := certification.Packet
			if latest == nil || signature.CreationTime.After(latest.CreationTime) {
				latest = signature
			}
		}
	}
	for _, direct := range entity.DirectSignatures {
		signature := direct.Packet
		if latest == nil || signature.CreationTime.After(latest.CreationTime) {
			latest = signature
		}
	}
	if latest == nil || latest.KeyLifetimeSecs == nil || *latest.KeyLifetimeSecs == 0 {
		return time.Time{}
	}
	return entity.PrimaryKey.CreationTime.Add(time.Duration(*latest.KeyLifetimeSecs) * time.Second).UTC()
}

var ErrIdentityMismatch = errors.New("uploaded key identity does not match the configured security contact")

func identityMatches(entity *openpgp.Entity, expected string) bool {
	name, email, err := parseIdentity(expected)
	if err != nil {
		return false
	}
	want := name
	if email != "" {
		want += " <" + email + ">"
	}
	for id := range entity.Identities {
		if strings.EqualFold(strings.TrimSpace(id), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

// Delete removes active public/private key files while preserving metadata and
// publication history in the database for auditability.
func (m *Manager) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range []string{publicKeyFile, privateKeyFile, retiredPrivate, stagedPublic, stagedPrivate} {
		if err := os.Remove(filepath.Join(m.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove security key file: %w", err)
		}
	}
	return nil
}

// EncryptReport encrypts a report to the project key and returns armored PGP.
func (m *Manager) EncryptReport(plaintext []byte) (string, error) {
	pub, err := m.PublicKey()
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil || len(entities) != 1 {
		return "", errors.New("stored OpenPGP public key is invalid")
	}
	return encryptWithEntity(entities[0], plaintext)
}

// DecryptReport decrypts armored PGP report content using the installation-
// secret-encrypted private key.
func (m *Manager) DecryptReport(ciphertext string) ([]byte, error) {
	entity, err := m.privateEntity()
	if err != nil {
		return nil, err
	}
	return decryptWithEntity(entity, ciphertext)
}

// RebaseInstallationSecret re-encrypts the existing private-key file under a
// replacement installation secret without changing the keypair or public key.
func (m *Manager) RebaseInstallationSecret(nextSecret []byte) error {
	if m == nil || len(nextSecret) != 32 {
		return errors.New("replacement installation secret must be 32 bytes")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	oldSecret := append([]byte(nil), m.secret...)
	entity, err := m.privateEntity()
	if err != nil {
		m.secret = append([]byte(nil), nextSecret...)
		if _, retryErr := m.privateEntity(); retryErr == nil {
			return nil
		}
		m.secret = oldSecret
		return err
	}
	private, err := armorEntity(entity, true)
	if err != nil {
		return err
	}
	m.secret = append([]byte(nil), nextSecret...)
	sealed, err := appcrypto.EncryptGCM(m.derivedKey(), private)
	if err != nil {
		m.secret = oldSecret
		return err
	}
	path := filepath.Join(m.dir, privateKeyFile)
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(sealed), 0600); err != nil {
		m.secret = oldSecret
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		m.secret = oldSecret
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY, 0600)
	if err != nil {
		_ = os.Remove(tmp)
		m.secret = oldSecret
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		m.secret = oldSecret
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		m.secret = oldSecret
		return err
	}
	dir, err := os.Open(m.dir)
	if err != nil {
		m.secret = oldSecret
		return err
	}
	err = dir.Sync()
	_ = dir.Close()
	if err != nil {
		return err
	}
	return nil
}

// HasPrivateKey reports whether the encrypted private-key material exists.
func (m *Manager) HasPrivateKey() (bool, error) {
	if m == nil {
		return false, errors.New("security key manager is unavailable")
	}
	_, err := os.Stat(filepath.Join(m.dir, privateKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func encryptWithEntity(entity *openpgp.Entity, plaintext []byte) (string, error) {
	var out bytes.Buffer
	armored, err := armor.Encode(&out, "PGP MESSAGE", nil)
	if err != nil {
		return "", err
	}
	writer, err := openpgp.Encrypt(armored, openpgp.EntityList{entity}, nil, nil, nil, nil)
	if err != nil {
		return "", fmt.Errorf("encrypt security report: %w", err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	if err := armored.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}

func decryptWithEntity(entity *openpgp.Entity, ciphertext string) ([]byte, error) {
	block, err := armor.Decode(strings.NewReader(ciphertext))
	if err != nil {
		return nil, fmt.Errorf("decode armored security report: %w", err)
	}
	if block.Type != "PGP MESSAGE" {
		return nil, errors.New("security report is not an armored PGP message")
	}
	message, err := openpgp.ReadMessage(block.Body, openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt security report: %w", err)
	}
	plain, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("read decrypted security report: %w", err)
	}
	return plain, nil
}

// EncryptForRecipient encrypts text to a supplied armored public key or an
// HTTPS URL containing one. URL fetches reject redirects and non-public IPs.
func EncryptForRecipient(ctx context.Context, publicKey string, plaintext []byte) (string, error) {
	publicKey = strings.TrimSpace(publicKey)
	if strings.HasPrefix(strings.ToLower(publicKey), "https://") {
		var err error
		publicKey, err = fetchPublicKey(ctx, publicKey)
		if err != nil {
			return "", err
		}
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(publicKey))
	if err != nil || len(entities) != 1 {
		return "", errors.New("researcher OpenPGP key is invalid")
	}
	return encryptWithEntity(entities[0], plaintext)
}

func fetchPublicKey(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || !validHost(strings.ToLower(u.Hostname())) {
		return "", errors.New("researcher key URL must be a valid HTTPS host URL")
	}
	transport := &http.Transport{DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(dialCtx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			if !ip.IP.IsGlobalUnicast() || ip.IP.IsPrivate() || ip.IP.IsLoopback() || ip.IP.IsLinkLocalUnicast() || ip.IP.IsUnspecified() {
				continue
			}
			conn, dialErr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialCtx, network, net.JoinHostPort(ip.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("researcher key URL resolves to no public addresses")
	}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var body []byte
	err = httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, u.String(), nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
		if readErr == nil && len(body) > 256*1024 {
			return errors.New("researcher OpenPGP key exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return "", fmt.Errorf("fetch researcher OpenPGP key: %w", err)
	}
	return string(body), nil
}

func (m *Manager) privateEntity() (*openpgp.Entity, error) {
	sealed, err := os.ReadFile(filepath.Join(m.dir, privateKeyFile))
	if err != nil {
		return nil, err
	}
	private, err := appcrypto.DecryptGCM(m.derivedKey(), string(sealed))
	if err != nil {
		return nil, fmt.Errorf("decrypt stored OpenPGP private key: %w", err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("stored OpenPGP private key is invalid")
	}
	return entities[0], nil
}

func (m *Manager) derivedKey() []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("caslink-security-pgp-v1\x00"))
	_, _ = h.Write(m.secret)
	return h.Sum(nil)
}

func (m *Manager) writeStaged(public, private []byte) error {
	for path, data := range map[string][]byte{filepath.Join(m.dir, stagedPublic): public, filepath.Join(m.dir, stagedPrivate): private} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			_ = os.Remove(filepath.Join(m.dir, stagedPublic))
			_ = os.Remove(filepath.Join(m.dir, stagedPrivate))
			return fmt.Errorf("write staged OpenPGP key: %w", err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			_ = os.Remove(filepath.Join(m.dir, stagedPublic))
			_ = os.Remove(filepath.Join(m.dir, stagedPrivate))
			return fmt.Errorf("secure staged OpenPGP key: %w", err)
		}
	}
	return nil
}

func armorEntity(entity *openpgp.Entity, private bool) ([]byte, error) {
	var out bytes.Buffer
	typeName := openpgp.PublicKeyType
	if private {
		typeName = openpgp.PrivateKeyType
	}
	writer, err := armor.Encode(&out, typeName, nil)
	if err != nil {
		return nil, err
	}
	if private {
		err = entity.SerializePrivate(writer, nil)
	} else {
		err = entity.Serialize(writer)
	}
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("serialize OpenPGP key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func parseIdentity(identity string) (string, string, error) {
	identity = strings.TrimSpace(identity)
	if identity == "" {
		return "", "", errors.New("security key identity is required")
	}
	if strings.Contains(identity, "<") || strings.Contains(identity, "@") {
		address, err := mail.ParseAddress(identity)
		if err != nil || address.Name == "" || address.Address == "" {
			return "", "", errors.New("security key identity must be a display name with a valid email address")
		}
		if strings.ContainsAny(address.Name, "()<>") {
			return "", "", errors.New("security key display name contains unsupported characters")
		}
		return address.Name, address.Address, nil
	}
	if strings.ContainsAny(identity, "()<>") {
		return "", "", errors.New("security key display name contains unsupported characters")
	}
	return identity, "", nil
}
