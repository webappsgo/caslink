package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

// TOTPService handles Two-Factor Authentication (TOTP)
type TOTPService struct {
	store *store.Store
	keyMu sync.RWMutex

	// encryptionKey is server.security.encryption_key (32 bytes, decoded),
	// used to encrypt/decrypt TOTP secrets at rest per AI.md PART 11.
	// May be nil if no key is configured, in which case new secrets are
	// stored in plaintext (should not happen after config.Load's first-run
	// key generation, but is handled defensively).
	encryptionKey        []byte
	encryptionKeyVersion int
}

// NewTOTPService creates a new TOTP service. encryptionKey must be the
// decoded 32-byte server.security.encryption_key (via crypto.DecodeKey);
// pass nil if no key is configured. keyVersion is the current
// server.security.encryption_key_version.
func NewTOTPService(st *store.Store, encryptionKey []byte, keyVersion int) *TOTPService {
	return &TOTPService{
		store:                st,
		encryptionKey:        append([]byte(nil), encryptionKey...),
		encryptionKeyVersion: keyVersion,
	}
}

// SetEncryptionKey refreshes the runtime key after root-key rotation.
func (s *TOTPService) SetEncryptionKey(key []byte, version int) error {
	if s == nil || len(key) != 32 || version < 1 {
		return errors.New("TOTP encryption key/version is invalid")
	}
	s.keyMu.Lock()
	s.encryptionKey = append([]byte(nil), key...)
	s.encryptionKeyVersion = version
	s.keyMu.Unlock()
	return nil
}

func (s *TOTPService) encryptionKeySnapshot() ([]byte, int) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return append([]byte(nil), s.encryptionKey...), s.encryptionKeyVersion
}

// encryptSecret encrypts a TOTP secret with AES-256-GCM per AI.md PART 11
// ("2FA secrets | Always encrypted | AES-256-GCM (server key)"). Returns the
// stored value and the key_version to persist alongside it. When no
// encryption key is configured, falls back to plaintext storage with
// key_version 0 rather than failing 2FA enrollment.
func (s *TOTPService) encryptSecret(plaintext string) (stored string, keyVersion int, err error) {
	key, version := s.encryptionKeySnapshot()
	if len(key) == 0 {
		return plaintext, 0, nil
	}
	ciphertext, err := appcrypto.EncryptGCM(key, []byte(plaintext))
	if err != nil {
		return "", 0, fmt.Errorf("failed to encrypt TOTP secret: %w", err)
	}
	return ciphertext, version, nil
}

// decryptSecret reverses encryptSecret. key_version 0 means the row predates
// at-rest encryption (or no key was configured when it was written) and is
// returned as-is.
func (s *TOTPService) decryptSecret(stored string, keyVersion int) (string, error) {
	if keyVersion == 0 {
		return stored, nil
	}
	key, _ := s.encryptionKeySnapshot()
	if len(key) == 0 {
		return "", fmt.Errorf("TOTP secret is encrypted but no encryption key is configured")
	}
	stored = strings.TrimPrefix(stored, "enc:v1:")
	plaintext, err := appcrypto.DecryptGCM(key, stored)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	return string(plaintext), nil
}

// GenerateTOTPSecret generates a new TOTP secret per PART 23
// Returns base32-encoded secret (e.g., "JBSWY3DPEHPK3PXP")
func (s *TOTPService) GenerateTOTPSecret() (string, error) {
	// Generate 20 random bytes (160 bits) for TOTP secret
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("failed to generate TOTP secret: %w", err)
	}

	// Encode as base32 (standard for TOTP)
	encoded := base32.StdEncoding.EncodeToString(secret)

	// Remove padding (= characters)
	encoded = strings.TrimRight(encoded, "=")

	return encoded, nil
}

// StorePendingTOTPFor persists an encrypted, disabled setup secret so a setup
// started on one cluster node can be verified on another.
func (s *TOTPService) StorePendingTOTPFor(userType string, userID int64, secret string) error {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return fmt.Errorf("invalid TOTP account")
	}
	stored, version, err := s.encryptSecret(secret)
	if err != nil {
		return err
	}
	_, err = s.store.UsersDB.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES(?,?,?,0,'[]',strftime('%s','now'),?) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,enabled=0,backup_codes='[]',created_at=excluded.created_at,key_version=excluded.key_version`, userType, userID, stored, version)
	if err != nil {
		return fmt.Errorf("store pending TOTP secret: %w", err)
	}
	return nil
}

// GetPendingTOTPFor returns an encrypted setup secret only while it is disabled.
func (s *TOTPService) GetPendingTOTPFor(userType string, userID int64) (string, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil || (userType != "user" && userType != "admin") || userID <= 0 {
		return "", fmt.Errorf("invalid TOTP account")
	}
	if _, err := s.store.UsersDB.Exec(`DELETE FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND created_at<strftime('%s','now')-900`, userType, userID); err != nil {
		return "", fmt.Errorf("discard expired pending TOTP setup: %w", err)
	}
	var stored string
	var version int
	err := s.store.UsersDB.QueryRow(`SELECT secret,key_version FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND created_at>=strftime('%s','now')-900`, userType, userID).Scan(&stored, &version)
	if err != nil {
		return "", err
	}
	return s.decryptSecret(stored, version)
}

// PrepareTOTPActivationFor verifies the administrator's intent and stores
// recovery hashes while keeping TOTP disabled until recovery-key acknowledgement.
func (s *TOTPService) PrepareTOTPActivationFor(userType string, userID int64, secret string) ([]string, error) {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return nil, fmt.Errorf("invalid TOTP account")
	}
	keys, err := s.GenerateRecoveryKeys()
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(keys))
	for i, key := range keys {
		hashes[i], err = s.HashRecoveryKey(key)
		if err != nil {
			return nil, err
		}
	}
	stored, version, err := s.encryptSecret(secret)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return nil, err
	}
	_, err = s.store.UsersDB.Exec(`UPDATE totp_secrets SET secret=?,enabled=0,backup_codes=?,created_at=strftime('%s','now'),key_version=? WHERE user_type=? AND user_id=? AND enabled=0`, stored, string(encoded), version, userType, userID)
	if err != nil {
		return nil, err
	}
	var exists int
	if err = s.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND backup_codes=?`, userType, userID, string(encoded)).Scan(&exists); err != nil || exists != 1 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("pending TOTP setup is missing")
	}
	return keys, nil
}

const totpActivationAcknowledgementTTL = 15 * time.Minute

// DiscardPendingTOTPFor invalidates an earlier unfinished TOTP enrollment.
func (s *TOTPService) DiscardPendingTOTPFor(userType string, userID int64) error {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return fmt.Errorf("invalid TOTP account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_pending_acknowledgements WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return fmt.Errorf("discard prior TOTP acknowledgement: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0`, userType, userID); err != nil {
			return fmt.Errorf("discard prior pending TOTP setup: %w", err)
		}
		return nil
	})
}

var (
	ErrTOTPActivationAcknowledgementInvalid = errors.New("invalid pending TOTP acknowledgement")
	ErrTOTPActivationAcknowledgementExpired = errors.New("pending TOTP acknowledgement expired")
)

// CreateTOTPActivationAcknowledgement returns an opaque one-use ID bound to
// the exact pending TOTP setup currently waiting for recovery-key confirmation.
func (s *TOTPService) CreateTOTPActivationAcknowledgement(userType string, userID int64) (string, error) {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return "", fmt.Errorf("invalid TOTP account")
	}
	var randomID [32]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", fmt.Errorf("generate TOTP acknowledgement ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(randomID[:])
	idHash := sha256.Sum256([]byte(id))
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var storedSecret, recoverySet string
		var setupCreatedAt int64
		if err := tx.QueryRowContext(ctx, `SELECT secret,backup_codes,created_at FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND backup_codes!='[]' AND created_at>=?`, userType, userID, now.Add(-totpActivationAcknowledgementTTL).Unix()).Scan(&storedSecret, &recoverySet, &setupCreatedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrTOTPActivationAcknowledgementInvalid
			}
			return fmt.Errorf("load pending TOTP setup for acknowledgement: %w", err)
		}
		secretHash := sha256.Sum256([]byte(storedSecret))
		recoveryHash := sha256.Sum256([]byte(recoverySet))
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_pending_acknowledgements WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return fmt.Errorf("replace prior TOTP acknowledgement: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_pending_acknowledgements(id_hash,user_type,user_id,setup_created_at,secret_hash,recovery_hash,expires_at) VALUES(?,?,?,?,?,?,?)`, hex.EncodeToString(idHash[:]), userType, userID, setupCreatedAt, hex.EncodeToString(secretHash[:]), hex.EncodeToString(recoveryHash[:]), now.Add(totpActivationAcknowledgementTTL).Unix()); err != nil {
			return fmt.Errorf("store TOTP acknowledgement: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// ConfirmTOTPActivationByAcknowledgement consumes the opaque ID and enables
// only the pending TOTP setup to which it was bound.
func (s *TOTPService) ConfirmTOTPActivationByAcknowledgement(userType string, userID int64, acknowledgementID string) error {
	if (userType != "user" && userType != "admin") || userID <= 0 || strings.TrimSpace(acknowledgementID) == "" {
		return ErrTOTPActivationAcknowledgementInvalid
	}
	idHash := sha256.Sum256([]byte(acknowledgementID))
	now := time.Now().UTC().Unix()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	expired := false
	invalid := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var setupCreatedAt, expiresAt int64
		var expectedSecretHash, expectedRecoveryHash string
		err := tx.QueryRowContext(ctx, `SELECT setup_created_at,secret_hash,recovery_hash,expires_at FROM totp_pending_acknowledgements WHERE id_hash=? AND user_type=? AND user_id=?`, hex.EncodeToString(idHash[:]), userType, userID).Scan(&setupCreatedAt, &expectedSecretHash, &expectedRecoveryHash, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		if err != nil {
			return fmt.Errorf("load TOTP acknowledgement: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_pending_acknowledgements WHERE id_hash=?`, hex.EncodeToString(idHash[:])); err != nil {
			return fmt.Errorf("consume TOTP acknowledgement: %w", err)
		}
		var storedSecret, recoverySet string
		var currentSetupCreatedAt int64
		err = tx.QueryRowContext(ctx, `SELECT secret,backup_codes,created_at FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND backup_codes!='[]'`, userType, userID).Scan(&storedSecret, &recoverySet, &currentSetupCreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			invalid = true
			return nil
		}
		if err != nil {
			return fmt.Errorf("load pending TOTP setup for acknowledgement: %w", err)
		}
		currentSecretHash := sha256.Sum256([]byte(storedSecret))
		currentRecoveryHash := sha256.Sum256([]byte(recoverySet))
		if currentSetupCreatedAt != setupCreatedAt || hex.EncodeToString(currentSecretHash[:]) != expectedSecretHash || hex.EncodeToString(currentRecoveryHash[:]) != expectedRecoveryHash {
			invalid = true
			return nil
		}
		if now >= expiresAt {
			expired = true
			_, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=? AND enabled=0 AND created_at=? AND secret=?`, userType, userID, setupCreatedAt, storedSecret)
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET enabled=1 WHERE user_type=? AND user_id=? AND enabled=0 AND backup_codes!='[]' AND created_at=? AND secret=?`, userType, userID, setupCreatedAt, storedSecret)
		if err != nil {
			return fmt.Errorf("activate acknowledged TOTP setup: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check acknowledged TOTP activation: %w", err)
		}
		if count != 1 {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		return nil
	})
	if err != nil {
		return err
	}
	if invalid {
		return ErrTOTPActivationAcknowledgementInvalid
	}
	if expired {
		return ErrTOTPActivationAcknowledgementExpired
	}
	return nil
}

// GenerateRecoveryKeys generates 10 recovery keys per PART 23 line 20024
// Format: {8-hex-chars}-{4-hex-chars} (e.g., "a1b2c3d4-e5f6")
func (s *TOTPService) GenerateRecoveryKeys() ([]string, error) {
	keys := make([]string, 10)

	for i := 0; i < 10; i++ {
		// Generate 6 random bytes (8 hex chars + 4 hex chars)
		randomBytes := make([]byte, 6)
		if _, err := rand.Read(randomBytes); err != nil {
			return nil, fmt.Errorf("failed to generate recovery key: %w", err)
		}

		// Convert to hex
		hexStr := hex.EncodeToString(randomBytes)

		// Format as {8-hex}-{4-hex}
		key := fmt.Sprintf("%s-%s", hexStr[:8], hexStr[8:])
		keys[i] = key
	}

	return keys, nil
}

// RegenerateRecoveryKeysFor replaces the unused recovery keys for an enabled
// account and returns the new plaintext values once.
func (s *TOTPService) RegenerateRecoveryKeysFor(userType string, userID int64) ([]string, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil || (userType != "user" && userType != "admin") || userID <= 0 {
		return nil, fmt.Errorf("invalid TOTP account")
	}
	keys, err := s.GenerateRecoveryKeys()
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(keys))
	for index, key := range keys {
		hashes[index], err = s.HashRecoveryKey(key)
		if err != nil {
			return nil, fmt.Errorf("hash recovery key: %w", err)
		}
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return nil, fmt.Errorf("encode recovery keys: %w", err)
	}
	result, err := s.store.UsersDB.Exec(`UPDATE totp_secrets SET backup_codes=? WHERE user_type=? AND user_id=? AND enabled=1`, string(encoded), userType, userID)
	if err != nil {
		return nil, fmt.Errorf("replace TOTP recovery keys: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("check TOTP recovery key update: %w", err)
	}
	if changed != 1 {
		return nil, fmt.Errorf("TOTP is not enabled for this account")
	}
	return keys, nil
}

// HashRecoveryKey hashes a recovery key with SHA-256 per AI.md PART 11.
func (s *TOTPService) HashRecoveryKey(key string) (string, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:]), nil
}

// VerifyRecoveryKey verifies a recovery key against its hash
func (s *TOTPService) VerifyRecoveryKey(key, hash string) bool {
	// Normalize: case-insensitive per PART 23 line 20030
	key = strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(hash, "$argon2id$") {
		return verifyPasswordArgon2id(key, hash)
	}
	actual := sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(actual[:])), []byte(strings.ToLower(hash))) == 1
}

// GenerateQRCodeURL generates a TOTP QR code URL for authenticator apps
// Per PART 23: Format is otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}
func (s *TOTPService) GenerateQRCodeURL(secret, issuer, accountName string) string {
	// URL format: otpauth://totp/Issuer:account@caslink.test?secret=SECRET&issuer=Issuer
	label := url.PathEscape(issuer + ":" + accountName)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// VerifyTOTPCode verifies a 6-digit TOTP code per RFC 6238
// Allows ±1 time step window (90 seconds total) to account for clock drift
func (s *TOTPService) VerifyTOTPCode(secret, code string) bool {
	// Validate input
	if len(code) != 6 {
		return false
	}

	// Decode base32 secret
	secret = strings.ToUpper(strings.TrimSpace(secret))
	secretBytes, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return false
	}

	// Get current time step (30 seconds per step per RFC 6238)
	currentStep := time.Now().Unix() / 30

	// Try current time step and ±1 window (to handle clock drift)
	for offset := -1; offset <= 1; offset++ {
		timeStep := currentStep + int64(offset)
		if subtle.ConstantTimeCompare([]byte(s.generateTOTPCode(secretBytes, timeStep)), []byte(code)) == 1 {
			return true
		}
	}

	return false
}

// generateTOTPCode generates a 6-digit TOTP code for a given time step per RFC 6238
func (s *TOTPService) generateTOTPCode(secret []byte, timeStep int64) string {
	// Convert time step to 8-byte big-endian
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(timeStep))

	// HMAC-SHA1 per RFC 6238
	h := hmac.New(sha1.New, secret)
	h.Write(buf)
	hash := h.Sum(nil)

	// Dynamic truncation per RFC 4226
	offset := hash[len(hash)-1] & 0x0F
	truncated := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF

	// Generate 6-digit code
	code := truncated % 1000000

	// Format with leading zeros
	return fmt.Sprintf("%06d", code)
}

// EnableTOTP enables TOTP for a user and generates recovery keys
func (s *TOTPService) EnableTOTP(userID int64, secret string) ([]string, error) {
	return s.EnableTOTPFor("user", userID, secret)
}

// EnableTOTPFor enables TOTP for either account type and generates recovery keys.
func (s *TOTPService) EnableTOTPFor(userType string, userID int64, secret string) ([]string, error) {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return nil, fmt.Errorf("invalid TOTP account")
	}
	// Generate recovery keys per PART 23 line 20024
	recoveryKeys, err := s.GenerateRecoveryKeys()
	if err != nil {
		return nil, fmt.Errorf("failed to generate recovery keys: %w", err)
	}

	// Hash each recovery key with SHA-256 before storing per AI.md PART 11.
	hashedKeys := make([]string, len(recoveryKeys))
	for i, key := range recoveryKeys {
		hashed, err := s.HashRecoveryKey(key)
		if err != nil {
			return nil, fmt.Errorf("failed to hash recovery key: %w", err)
		}
		hashedKeys[i] = hashed
	}

	// Encrypt the secret at rest with AES-256-GCM per AI.md PART 11
	// ("2FA secrets | Always encrypted | AES-256-GCM (server key)").
	storedSecret, keyVersion, err := s.encryptSecret(secret)
	if err != nil {
		return nil, err
	}

	// Convert hashed keys to JSON for storage
	// Format: ["hash1", "hash2", ...]
	backupCodesJSON := fmt.Sprintf("[\"%s\"]", strings.Join(hashedKeys, "\",\""))

	// Store TOTP secret and recovery keys in database per PART 23 line 7010-7021
	query := `INSERT INTO totp_secrets (user_type, user_id, secret, enabled, backup_codes, created_at, key_version)
	          VALUES (?, ?, ?, 1, ?, strftime('%s', 'now'), ?)
	          ON CONFLICT(user_type, user_id) DO UPDATE SET
	          secret = excluded.secret,
	          enabled = 1,
	          backup_codes = excluded.backup_codes,
	          created_at = strftime('%s', 'now'),
	          key_version = excluded.key_version`

	_, err = s.store.UsersDB.Exec(query, userType, userID, storedSecret, backupCodesJSON, keyVersion)
	if err != nil {
		return nil, fmt.Errorf("failed to store TOTP secret: %w", err)
	}

	// Return plaintext recovery keys to show user ONCE per PART 23 line 20026
	return recoveryKeys, nil
}

// DisableTOTP disables TOTP for a user
func (s *TOTPService) DisableTOTP(userID int64) error {
	return s.DisableTOTPFor("user", userID)
}

// DisableTOTPFor disables TOTP and deletes recovery codes for either account type.
func (s *TOTPService) DisableTOTPFor(userType string, userID int64) error {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return fmt.Errorf("invalid TOTP account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		return disableTOTPInTx(ctx, tx, userType, userID)
	})
	if err != nil {
		return fmt.Errorf("failed to delete TOTP credentials: %w", err)
	}

	// Note: Email notification handled by caller (handler layer has access to EmailService)

	return nil
}

func disableTOTPInTx(ctx context.Context, tx *sql.Tx, userType string, userID int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
		return fmt.Errorf("delete TOTP secret: %w", err)
	}
	if userType == "user" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_id=?`, fmt.Sprintf("%d", userID)); err != nil {
			return fmt.Errorf("delete user recovery keys: %w", err)
		}
	}
	return nil
}

// UseRecoveryKey marks a recovery key as used (single-use per PART 23 line 20029)
func (s *TOTPService) UseRecoveryKey(userID int64, key string) error {
	return s.UseRecoveryKeyFor("user", userID, key)
}

// UseRecoveryKeyFor consumes a recovery key for either an administrator or a
// regular user without exposing which account type failed.
func (s *TOTPService) UseRecoveryKeyFor(userType string, userID int64, key string) error {
	if userType != "admin" && userType != "user" {
		return fmt.Errorf("invalid recovery account type")
	}
	// Normalize key: case-insensitive per PART 23 line 20030
	key = strings.ToLower(strings.TrimSpace(key))

	// Read-modify-write must be atomic: two concurrent requests presenting the
	// same recovery key could otherwise both pass verification before either
	// write lands (TOCTOU), consuming a single-use key twice. Wrap the whole
	// read/verify/update cycle in one transaction.
	return s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		var backupCodesJSON string
		query := `SELECT backup_codes FROM totp_secrets WHERE user_type = ? AND user_id = ? AND enabled = 1`
		if err := tx.QueryRow(query, userType, userID).Scan(&backupCodesJSON); err != nil {
			return fmt.Errorf("no active 2FA found")
		}
		var hashes []string
		if backupCodesJSON != "" {
			if err := json.Unmarshal([]byte(backupCodesJSON), &hashes); err != nil {
				return fmt.Errorf("failed to parse backup codes: %w", err)
			}
		}
		matchedIndex := -1
		for i, hash := range hashes {
			if s.VerifyRecoveryKey(key, hash) {
				matchedIndex = i
				break
			}
		}
		if matchedIndex == -1 {
			return fmt.Errorf("invalid or already used recovery key")
		}
		hashes = append(hashes[:matchedIndex], hashes[matchedIndex+1:]...)
		newBackupCodes, err := json.Marshal(hashes)
		if err != nil {
			return fmt.Errorf("failed to serialize backup codes: %w", err)
		}
		updateQuery := `UPDATE totp_secrets SET backup_codes = ? WHERE user_type = ? AND user_id = ?`
		if _, err := tx.Exec(updateQuery, string(newBackupCodes), userType, userID); err != nil {
			return fmt.Errorf("failed to update backup codes: %w", err)
		}
		return nil
	})
}

// GetRemainingRecoveryKeyCount returns count of unused recovery keys
func (s *TOTPService) GetRemainingRecoveryKeyCount(userID int64) (int, error) {
	return s.GetRemainingRecoveryKeyCountFor("user", userID)
}

// GetRemainingRecoveryKeyCountFor returns the remaining key count by account type.
func (s *TOTPService) GetRemainingRecoveryKeyCountFor(userType string, userID int64) (int, error) {
	var backupCodesJSON string
	query := `SELECT backup_codes FROM totp_secrets WHERE user_type = ? AND user_id = ? AND enabled = 1`

	err := s.store.UsersDB.QueryRow(query, userType, userID).Scan(&backupCodesJSON)
	if err != nil {
		return 0, fmt.Errorf("no active 2FA found")
	}

	// Count keys in JSON array
	// Simple count: remove brackets, count comma-separated items
	backupCodesJSON = strings.Trim(backupCodesJSON, "[]")
	if backupCodesJSON == "" {
		return 0, nil
	}

	hashes := strings.Split(backupCodesJSON, "\",\"")
	return len(hashes), nil
}

// GetTOTPSecret retrieves the TOTP secret for a user, decrypting it if it
// was stored encrypted (key_version > 0).
func (s *TOTPService) GetTOTPSecret(userID int64) (string, error) {
	return s.GetTOTPSecretFor("user", userID)
}

// GetTOTPSecretFor retrieves an enabled TOTP secret for either account type.
func (s *TOTPService) GetTOTPSecretFor(userType string, userID int64) (string, error) {
	var secret string
	var enabled int
	var keyVersion int
	query := `SELECT secret, enabled, key_version FROM totp_secrets WHERE user_type = ? AND user_id = ?`

	err := s.store.UsersDB.QueryRow(query, userType, userID).Scan(&secret, &enabled, &keyVersion)
	if err != nil {
		return "", fmt.Errorf("no TOTP secret found")
	}

	if enabled != 1 {
		return "", fmt.Errorf("TOTP not enabled")
	}

	return s.decryptSecret(secret, keyVersion)
}

// HasTOTP checks if a user has TOTP enabled
func (s *TOTPService) HasTOTP(userID int64) bool {
	var enabled int
	query := `SELECT enabled FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`

	err := s.store.UsersDB.QueryRow(query, userID).Scan(&enabled)
	if err != nil {
		return false
	}

	return enabled == 1
}
