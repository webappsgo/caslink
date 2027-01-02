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
	"errors"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

// TOTPService handles Two-Factor Authentication (TOTP)
type TOTPService struct {
	store *store.Store
	keyMu sync.RWMutex

	// encryptionKey is security.encryption_key (32 bytes, decoded), used for
	// encrypted TOTP secrets at rest per AI.md PART 11.
	encryptionKey        []byte
	encryptionKeyVersion int
}

// NewTOTPService creates a new TOTP service. encryptionKey must be the
// decoded 32-byte security.encryption_key (via crypto.DecodeKey);
// pass nil if no key is configured. keyVersion is the current
// security.encryption_key.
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
// stored value uses the enc:v1: envelope required by AI.md.
func (s *TOTPService) encryptSecret(plaintext string) (stored string, keyVersion int, err error) {
	key, version := s.encryptionKeySnapshot()
	if len(key) == 0 {
		return "", 0, errors.New("TOTP encryption key is unavailable")
	}
	ciphertext, err := appcrypto.EncryptGCM(key, []byte(plaintext))
	if err != nil {
		return "", 0, fmt.Errorf("failed to encrypt TOTP secret: %w", err)
	}
	return "enc:v1:" + ciphertext, version, nil
}

func (s *TOTPService) decryptSecret(stored, userType string, userID, rowID int64, state string) (string, error) {
	if !strings.HasPrefix(stored, "enc:v1:") {
		return "", errors.New("TOTP secret is not encrypted")
	}
	key, _ := s.encryptionKeySnapshot()
	if len(key) != 32 {
		return "", errors.New("TOTP secret is encrypted but no encryption key is configured")
	}
	plaintext, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(stored, "enc:v1:"))
	if err == nil {
		return string(plaintext), nil
	}
	previous, previousErr := s.previousEncryptionKey(key)
	logFailure := func() {
		log.Printf("WARN security.decrypt_failed table=totp_secrets row_id=%d user_type=%s", rowID, userType)
	}
	if previousErr != nil || len(previous) != 32 {
		logFailure()
		return "", fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	plaintext, err = appcrypto.DecryptGCM(previous, strings.TrimPrefix(stored, "enc:v1:"))
	if err != nil {
		logFailure()
		return "", fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	upgraded, err := appcrypto.EncryptGCM(key, plaintext)
	if err != nil {
		return "", fmt.Errorf("re-encrypt TOTP secret: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := `UPDATE totp_secrets SET secret=? WHERE user_type=? AND user_id=? AND state=? AND secret=?`
		args := []any{"enc:v1:" + upgraded, userType, userID, state, stored}
		if state == "pending_setup" {
			query += ` AND pending_expires_at>?`
			args = append(args, time.Now().Unix())
		}
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("upgrade TOTP secret encryption: %w", err)
	}
	return string(plaintext), nil
}

func (s *TOTPService) previousEncryptionKey(current []byte) ([]byte, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return nil, errors.New("previous encryption key is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var wrapped, expires string
	err := s.store.ServerDB.QueryRowContext(ctx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='encryption_key_previous_until' WHERE p.name='encryption_key_previous'`).Scan(&wrapped, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	until, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().UTC().Before(until) {
		return nil, errors.New("previous encryption key grace has expired")
	}
	if !strings.HasPrefix(wrapped, "enc:v1:") {
		return nil, errors.New("previous encryption key is not wrapped")
	}
	previous, err := appcrypto.DecryptGCM(current, strings.TrimPrefix(wrapped, "enc:v1:"))
	if err != nil || len(previous) != 32 {
		return nil, errors.New("previous encryption key cannot be opened")
	}
	return previous, nil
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
	stored, _, err := s.encryptSecret(secret)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' AND set_id IN (SELECT set_id FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='totp')`, userType, userID, userType, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='totp' AND used_at IS NULL`, userType, userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at) VALUES(?,?,?,'pending_setup',strftime('%s','now')+900,strftime('%s','now')) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,state='pending_setup',pending_expires_at=excluded.pending_expires_at,created_at=excluded.created_at,last_used=NULL WHERE totp_secrets.state!='active'`, userType, userID, stored)
		if err != nil {
			return fmt.Errorf("store pending TOTP secret: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return fmt.Errorf("TOTP is already active")
		}
		return nil
	})
}

// GetPendingTOTPFor returns an encrypted setup secret only while it is disabled.
func (s *TOTPService) GetPendingTOTPFor(userType string, userID int64) (string, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil || (userType != "user" && userType != "admin") || userID <= 0 {
		return "", fmt.Errorf("invalid TOTP account")
	}
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err := s.store.UsersDB.ExecContext(writeCtx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=? AND state='pending_setup' AND pending_expires_at<=strftime('%s','now')`, userType, userID)
	writeCancel()
	if err != nil {
		return "", fmt.Errorf("discard expired pending TOTP setup: %w", err)
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer readCancel()
	var stored string
	var rowID int64
	err = s.store.UsersDB.QueryRowContext(readCtx, `SELECT id,secret FROM totp_secrets WHERE user_type=? AND user_id=? AND state='pending_setup' AND pending_expires_at>strftime('%s','now')`, userType, userID).Scan(&rowID, &stored)
	if err != nil {
		return "", err
	}
	return s.decryptSecret(stored, userType, userID, rowID, "pending_setup")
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
	stored, _, err := s.encryptSecret(secret)
	if err != nil {
		return nil, err
	}
	setID := uuid.NewString()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET secret=?,state='pending_ack',pending_expires_at=?,created_at=strftime('%s','now') WHERE user_type=? AND user_id=? AND state='pending_setup' AND pending_expires_at>?`, stored, time.Now().UTC().Add(totpActivationAcknowledgementTTL).Unix(), userType, userID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("pending TOTP setup is missing or expired")
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'pending_ack')`, userType, userID, setID, hashRecoveryKey(key)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' AND set_id IN (SELECT set_id FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='totp')`, userType, userID, userType, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='totp' AND used_at IS NULL`, userType, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=? AND state!='active'`, userType, userID)
		return err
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
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(randomID[:])
	idHash := sha256.Sum256([]byte(id))
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var credentialID int64
		var setID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM totp_secrets WHERE user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`, userType, userID, now.Unix()).Scan(&credentialID); err != nil {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		if err := tx.QueryRowContext(ctx, `SELECT set_id FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' GROUP BY set_id ORDER BY MAX(id) DESC LIMIT 1`, userType, userID).Scan(&setID); err != nil {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		digest, err := recoveryKeySetDigest(ctx, tx, userType, userID, setID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='totp' AND used_at IS NULL`, userType, userID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,set_digest,expires_at) VALUES(?,?,?,'totp',?,?,?,?)`, hex.EncodeToString(idHash[:]), userType, userID, fmt.Sprint(credentialID), setID, digest, now.Add(totpActivationAcknowledgementTTL).Unix())
		return err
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
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var credentialID int64
		var credentialText, setID, digest string
		var expires int64
		err := tx.QueryRowContext(ctx, `SELECT credential_id,set_id,set_digest,expires_at FROM recovery_acknowledgements WHERE id_hash=? AND user_type=? AND user_id=? AND credential_kind='totp' AND used_at IS NULL`, hex.EncodeToString(idHash[:]), userType, userID).Scan(&credentialText, &setID, &digest, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		if err != nil {
			return err
		}
		if parsed, parseErr := strconv.ParseInt(credentialText, 10, 64); parseErr != nil {
			return ErrTOTPActivationAcknowledgementInvalid
		} else {
			credentialID = parsed
		}
		if now >= expires {
			expired = true
			return nil
		}
		actual, err := recoveryKeySetDigest(ctx, tx, userType, userID, setID)
		if err != nil {
			return err
		}
		if actual != digest {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		result, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET state='active',pending_expires_at=NULL WHERE id=? AND user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`, credentialID, userType, userID, now)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 {
			return ErrTOTPActivationAcknowledgementInvalid
		}
		if _, err = tx.ExecContext(ctx, `UPDATE recovery_keys SET state='active' WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack'`, userType, userID, setID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id<>?`, userType, userID, setID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at=? WHERE id_hash=? AND used_at IS NULL`, now, hex.EncodeToString(idHash[:]))
		return err
	})
	if err != nil {
		return err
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
	setID := uuid.NewString()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var factorCount int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active')+(SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active')`, userType, userID, userType, userID).Scan(&factorCount); err != nil {
			return err
		}
		if factorCount == 0 {
			return fmt.Errorf("no active MFA credential")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return err
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'active')`, userType, userID, setID, hashRecoveryKey(key)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("replace recovery keys: %w", err)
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
	keys, err := s.GenerateRecoveryKeys()
	if err != nil {
		return nil, err
	}
	stored, _, err := s.encryptSecret(secret)
	if err != nil {
		return nil, err
	}
	setID := uuid.NewString()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at) VALUES(?,?,?,'active',NULL,strftime('%s','now')) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,state='active',pending_expires_at=NULL,created_at=excluded.created_at,last_used=NULL`, userType, userID, stored); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return err
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'active')`, userType, userID, setID, hashRecoveryKey(key)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to store TOTP secret: %w", err)
	}
	return keys, nil
}

// DisableTOTP disables TOTP for a user
func (s *TOTPService) DisableTOTP(userID int64) error {
	return s.DisableTOTPFor("user", userID)
}

// DisableTOTPFor disables TOTP and deletes recovery codes for either account type.
func (s *TOTPService) DisableTOTPFor(userType string, userID int64) error {
	return s.disableTOTPFor(userType, userID, false)
}

// DisableTOTPForWithMFA atomically preserves another active factor when MFA
// is required for this account.
func (s *TOTPService) DisableTOTPForWithMFA(userType string, userID int64, required bool, methodPolicy ...[]string) error {
	return s.disableTOTPFor(userType, userID, required, methodPolicy...)
}

func (s *TOTPService) disableTOTPFor(userType string, userID int64, required bool, methodPolicy ...[]string) error {
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return fmt.Errorf("invalid TOTP account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if required {
			methods := []string{"totp", "passkey"}
			if len(methodPolicy) > 0 {
				methods = methodPolicy[0]
			}
			allowPasskey, allowTOTP := false, false
			for _, m := range methods {
				allowPasskey = allowPasskey || m == "passkey"
				allowTOTP = allowTOTP || m == "totp"
			}
			if !allowTOTP {
				return disableTOTPInTx(ctx, tx, userType, userID)
			}
			var n int
			if allowPasskey {
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'`, userType, userID).Scan(&n); err != nil {
					return err
				}
			}
			if n == 0 {
				return ErrLastMFAFactor
			}
		}
		return disableTOTPInTx(ctx, tx, userType, userID)
	})
	if err != nil {
		return fmt.Errorf("failed to delete TOTP credentials: %w", err)
	}
	return nil
}

func disableTOTPInTx(ctx context.Context, tx *sql.Tx, userType string, userID int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
		return fmt.Errorf("delete TOTP secret: %w", err)
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'`, userType, userID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return err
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
	if (userType != "admin" && userType != "user") || userID <= 0 {
		return fmt.Errorf("invalid recovery account type")
	}
	keyHash := hashRecoveryKey(strings.ToLower(strings.TrimSpace(key)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,key_hash FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, userType, userID)
		if err != nil {
			return err
		}
		var match int64
		for rows.Next() {
			var id int64
			var hash string
			if err := rows.Scan(&id, &hash); err != nil {
				return errors.Join(err, rows.Close())
			}
			if subtle.ConstantTimeCompare([]byte(strings.ToLower(hash)), []byte(keyHash)) == 1 {
				match = id
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if match == 0 {
			return fmt.Errorf("invalid or already used recovery key")
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at=? WHERE id=? AND user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, time.Now().UTC().Unix(), match, userType, userID)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 {
			return fmt.Errorf("invalid or already used recovery key")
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
	if (userType != "user" && userType != "admin") || userID <= 0 {
		return 0, fmt.Errorf("invalid recovery account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, userType, userID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count recovery keys: %w", err)
	}
	return count, nil
}

// GetTOTPSecret retrieves the TOTP secret for a user, decrypting it if it
// is stored in the canonical encrypted envelope.
func (s *TOTPService) GetTOTPSecret(userID int64) (string, error) {
	return s.GetTOTPSecretFor("user", userID)
}

// GetTOTPSecretFor retrieves an enabled TOTP secret for either account type.
func (s *TOTPService) GetTOTPSecretFor(userType string, userID int64) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var secret string
	var rowID int64
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id,secret FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active'`, userType, userID).Scan(&rowID, &secret)
	if err != nil {
		return "", fmt.Errorf("no active TOTP secret found")
	}
	return s.decryptSecret(secret, userType, userID, rowID, "active")
}

// HasTOTP checks if a user has TOTP enabled
func (s *TOTPService) HasTOTP(userID int64) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=? AND state='active'`, userID).Scan(&count)
	return err == nil && count > 0
}
