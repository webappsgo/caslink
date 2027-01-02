package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/webappsgo/caslink/src/server/store"
)

const (
	recoveryKeyDBTimeout      = 30 * time.Second
	recoveryKeyCount          = 10
	webauthnSessionTTL        = 5 * time.Minute
	webauthnSessionCookieAge  = int(webauthnSessionTTL / time.Second)
	passkeyAcknowledgementTTL = 15 * time.Minute
)

var ErrPasskeyNotFound = errors.New("passkey not found")
var ErrLastMFAFactor = errors.New("cannot remove the last required MFA factor")

// PasskeyCredential is a stored WebAuthn credential record returned to callers.
type PasskeyCredential struct {
	ID             string
	UserID         string
	CredentialID   string
	Name           string
	AAGUID         string
	SignCount      uint32
	UserVerified   bool
	BackupEligible bool
	BackupState    bool
	CreatedAt      time.Time
	LastUsed       *time.Time
}

// webAuthnUser is the internal adapter that satisfies webauthn.User for a given
// user's ID, display name, and current credential set.
type webAuthnUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webAuthnUser) WebAuthnName() string                       { return u.name }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// WebAuthnService wraps go-webauthn to provide registration, login, credential
// management, and recovery-key operations against the project's UsersDB.
type WebAuthnService struct {
	store  *store.Store
	wauth  *webauthn.WebAuthn
	rpid   string
	origin string
}

// NewWebAuthnService creates and validates a new WebAuthnService.
// rpid must be a bare domain (e.g. "caslink.test"); origin must be the fully
// qualified origin (e.g. "https://caslink.test").
func NewWebAuthnService(st *store.Store, rpid, origin string) (*WebAuthnService, error) {
	if st == nil {
		return nil, fmt.Errorf("WebAuthn store is unavailable")
	}
	wauth, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "Caslink URL Shortener",
		RPID:          rpid,
		RPOrigins:     []string{origin},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create WebAuthn instance: %w", err)
	}
	return &WebAuthnService{
		store:  st,
		wauth:  wauth,
		rpid:   rpid,
		origin: origin,
	}, nil
}

// StoreSession persists WebAuthn ceremony state in the shared user database so
// any cluster node can finish the assertion or registration.
func (s *WebAuthnService) StoreSession(userID string, data *webauthn.SessionData, binding ...string) (string, error) {
	if len(binding) > 1 || (len(binding) == 1 && strings.TrimSpace(binding[0]) == "") {
		return "", fmt.Errorf("webauthn: invalid ceremony binding")
	}
	var bindingHash any
	if len(binding) == 1 {
		hash := sha256.Sum256([]byte(binding[0]))
		bindingHash = hex.EncodeToString(hash[:])
	}
	return s.storeSession(userID, data, bindingHash)
}

// StoreSessionWithBindingHash persists a ceremony bound to an already hashed
// authenticated session or token fingerprint.
func (s *WebAuthnService) StoreSessionWithBindingHash(userID string, data *webauthn.SessionData, bindingHash string) (string, error) {
	if !validSHA256Hex(bindingHash) {
		return "", fmt.Errorf("webauthn: invalid ceremony binding hash")
	}
	return s.storeSession(userID, data, bindingHash)
}

func (s *WebAuthnService) StoreDiscoverableLoginSession(data *webauthn.SessionData) (string, error) {
	if data == nil || len(data.UserID) != 0 {
		return "", fmt.Errorf("webauthn: invalid discoverable login session")
	}
	sessID := uuid.NewString()
	payload, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("webauthn: encode discoverable login session: %w", err)
	}
	expires := time.Now().UTC().Add(webauthnSessionTTL).Unix()
	if err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE expires_at<=? OR used_at IS NOT NULL`, now); err != nil {
			return fmt.Errorf("webauthn: prune discoverable login sessions: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_challenges(id,purpose,user_type,user_id,binding,challenge,rp_id,origin,session_data,expires_at) VALUES(?,'login',NULL,NULL,NULL,?,?,?,?,?)`, sessID, data.Challenge, s.rpid, s.origin, payload, expires); err != nil {
			return fmt.Errorf("webauthn: store discoverable login session: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	return sessID, nil
}

func (s *WebAuthnService) LoadDiscoverableLoginSession(sessID string) (*webauthn.SessionData, error) {
	if strings.TrimSpace(sessID) == "" {
		return nil, fmt.Errorf("webauthn: missing discoverable login session")
	}
	var payload []byte
	consumed := false
	now := time.Now().UTC().Unix()
	if err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT session_data FROM webauthn_challenges WHERE id=? AND purpose='login' AND user_type IS NULL AND user_id IS NULL AND binding IS NULL AND used_at IS NULL AND expires_at>?`, sessID, now).Scan(&payload); err != nil {
			return err
		}
		result, err := tx.Exec(`UPDATE webauthn_challenges SET used_at=? WHERE id=? AND purpose='login' AND user_type IS NULL AND user_id IS NULL AND binding IS NULL AND used_at IS NULL AND expires_at>?`, now, sessID, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		consumed = err == nil && count == 1
		return err
	}); err != nil {
		return nil, fmt.Errorf("webauthn: consume discoverable login session: %w", err)
	}
	if !consumed {
		return nil, fmt.Errorf("webauthn: discoverable login session is unavailable")
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal(payload, &sessionData); err != nil || len(sessionData.UserID) != 0 {
		return nil, fmt.Errorf("webauthn: invalid stored discoverable login session")
	}
	return &sessionData, nil
}

func (s *WebAuthnService) storeSession(userID string, data *webauthn.SessionData, bindingHash any) (string, error) {
	if strings.TrimSpace(userID) == "" || data == nil {
		return "", fmt.Errorf("webauthn: invalid ceremony session")
	}
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return "", err
	}
	sessID := uuid.NewString()
	payload, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("webauthn: encode ceremony session: %w", err)
	}
	expires := time.Now().UTC().Add(webauthnSessionTTL).Unix()
	purpose := "register"
	if len(data.AllowedCredentialIDs) > 0 {
		purpose = "login"
	}
	err = s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE expires_at<=? OR used_at IS NOT NULL`, now); err != nil {
			return fmt.Errorf("webauthn: prune ceremony challenges: %w", err)
		}
		deleteQuery := `DELETE FROM webauthn_challenges WHERE user_type=? AND user_id=? AND purpose=? AND binding IS NULL`
		deleteArgs := []any{userType, accountID, purpose}
		if bindingHash != nil {
			deleteQuery = `DELETE FROM webauthn_challenges WHERE user_type=? AND user_id=? AND purpose=? AND binding=?`
			deleteArgs = append(deleteArgs, bindingHash)
		}
		if _, err := tx.Exec(deleteQuery, deleteArgs...); err != nil {
			return fmt.Errorf("webauthn: replace prior ceremony challenge: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_challenges(id,purpose,user_type,user_id,binding,challenge,rp_id,origin,session_data,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, sessID, purpose, userType, accountID, bindingHash, data.Challenge, s.rpid, s.origin, payload, expires); err != nil {
			return fmt.Errorf("webauthn: persist ceremony challenge: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return sessID, nil
}

// LoadSession retrieves and removes the WebAuthn ceremony session keyed by
// sessID. Returns (nil, "", nil) when the session does not exist or has expired.
func (s *WebAuthnService) LoadSession(sessID string, binding ...string) (*webauthn.SessionData, string, error) {
	if len(binding) > 1 || (len(binding) == 1 && strings.TrimSpace(binding[0]) == "") {
		return nil, "", fmt.Errorf("webauthn: invalid ceremony binding")
	}
	var bindingHash any
	if len(binding) == 1 {
		hash := sha256.Sum256([]byte(binding[0]))
		bindingHash = hex.EncodeToString(hash[:])
	}
	return s.loadSession(sessID, bindingHash)
}

// LoadSessionWithBindingHash consumes a ceremony only for its authenticated
// session or token fingerprint.
func (s *WebAuthnService) LoadSessionWithBindingHash(sessID, bindingHash string) (*webauthn.SessionData, string, error) {
	if !validSHA256Hex(bindingHash) {
		return nil, "", fmt.Errorf("webauthn: invalid ceremony binding hash")
	}
	return s.loadSession(sessID, bindingHash)
}

func (s *WebAuthnService) loadSession(sessID string, bindingHash any) (*webauthn.SessionData, string, error) {
	if strings.TrimSpace(sessID) == "" {
		return nil, "", nil
	}
	var userType string
	var accountID int64
	var payload []byte
	var expires int64
	consumed := false
	now := time.Now().UTC().Unix()
	err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		query := `SELECT user_type,user_id,session_data,expires_at FROM webauthn_challenges WHERE id=? AND purpose IN ('register','login') AND used_at IS NULL AND expires_at>? AND binding IS NULL`
		queryArgs := []any{sessID, now}
		if bindingHash != nil {
			query = `SELECT user_type,user_id,session_data,expires_at FROM webauthn_challenges WHERE id=? AND purpose IN ('register','login') AND used_at IS NULL AND expires_at>? AND binding=?`
			queryArgs = append(queryArgs, bindingHash)
		}
		if err := tx.QueryRow(query, queryArgs...).Scan(&userType, &accountID, &payload, &expires); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return fmt.Errorf("webauthn: load ceremony session: %w", err)
		}
		consumeQuery := `UPDATE webauthn_challenges SET used_at=? WHERE id=? AND used_at IS NULL AND expires_at>? AND binding IS NULL`
		consumeArgs := []any{now, sessID, now}
		if bindingHash != nil {
			consumeQuery = `UPDATE webauthn_challenges SET used_at=? WHERE id=? AND used_at IS NULL AND expires_at>? AND binding=?`
			consumeArgs = append(consumeArgs, bindingHash)
		}
		result, err := tx.Exec(consumeQuery, consumeArgs...)
		if err != nil {
			return fmt.Errorf("webauthn: consume ceremony session: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("webauthn: check ceremony session consumption: %w", err)
		}
		consumed = count == 1
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("webauthn: consume ceremony session: %w", err)
	}
	if !consumed {
		return nil, "", nil
	}
	if time.Now().UTC().Unix() >= expires {
		return nil, "", nil
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(payload, &data); err != nil {
		return nil, "", fmt.Errorf("webauthn: decode ceremony session: %w", err)
	}
	return &data, webAuthnAccountKey(userType, accountID), nil
}

// WebAuthnSessionCookieAge is the Max-Age (seconds) to use for the ceremony cookie.
const WebAuthnSessionCookieAge = webauthnSessionCookieAge

// BeginRegistration starts a WebAuthn credential-creation ceremony and returns
// the options that must be delivered to the browser along with session data the
// caller must persist (e.g. in the HTTP session) until FinishRegistration.
func (s *WebAuthnService) BeginRegistration(userID, username, displayName string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return nil, nil, err
	}
	userHandle, err := s.userHandle(userType, accountID)
	if err != nil {
		return nil, nil, fmt.Errorf("webauthn: load account handle: %w", err)
	}
	credentials, err := s.loadAllCredentials(userID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load credentials for registration: %w", err)
	}

	user := &webAuthnUser{
		id:          userHandle,
		name:        username,
		displayName: displayName,
		credentials: credentials,
	}

	// Exclude already-registered credentials so the same authenticator cannot
	// be registered twice for the same account.
	var exclusions []protocol.CredentialDescriptor
	for _, c := range credentials {
		exclusions = append(exclusions, c.Descriptor())
	}

	options, sessionData, err := s.wauth.BeginRegistration(
		user,
		webauthn.WithExclusions(exclusions),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			UserVerification:   protocol.VerificationRequired,
		}),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to begin WebAuthn registration: %w", err)
	}

	return options, sessionData, nil
}

// FinishRegistrationPendingWithCredentialID validates and stores a new
// credential as pending, returning its stored credential ID for an
// acknowledgement record.
func (s *WebAuthnService) FinishRegistrationPendingWithCredentialID(userID, credentialName string, sessionData *webauthn.SessionData, r *http.Request) (string, error) {
	return s.finishRegistrationWithCredentialID(userID, credentialName, sessionData, r)
}

func (s *WebAuthnService) finishRegistrationWithCredentialID(userID, credentialName string, sessionData *webauthn.SessionData, r *http.Request) (string, error) {
	if sessionData == nil {
		return "", fmt.Errorf("webauthn: missing or expired registration session")
	}
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return "", err
	}
	userHandle, err := s.userHandle(userType, accountID)
	if err != nil {
		return "", fmt.Errorf("webauthn: load account handle: %w", err)
	}
	credentials, err := s.loadAllCredentials(userID)
	if err != nil {
		return "", fmt.Errorf("failed to load credentials for finish registration: %w", err)
	}

	user := &webAuthnUser{
		id:          userHandle,
		credentials: credentials,
	}

	credential, err := s.wauth.FinishRegistration(user, *sessionData, r)
	if err != nil {
		return "", fmt.Errorf("WebAuthn registration failed: %w", err)
	}

	return s.saveCredentialWithID(userID, credentialName, credential, false)
}

// CreatePendingAcknowledgement binds a one-time opaque acknowledgement ID to
// one pending passkey and expires it after the PART 34 confirmation window.
func (s *WebAuthnService) CreatePendingAcknowledgement(userID, credentialID string) (string, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(credentialID) == "" {
		return "", fmt.Errorf("webauthn: invalid pending acknowledgement binding")
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("webauthn: generate pending acknowledgement: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	now := time.Now().UTC()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return "", err
	}
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var storedID, setID string
		var expiresAt int64
		if err := tx.QueryRowContext(ctx, `SELECT id,pending_expires_at FROM passkeys WHERE user_type=? AND user_id=? AND state='pending_ack' AND (id=? OR credential_id=?)`, userType, accountID, credentialID, credentialID).Scan(&storedID, &expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrPasskeyAcknowledgementInvalid
			}
			return fmt.Errorf("webauthn: load pending passkey: %w", err)
		}
		if expiresAt <= now.Unix() {
			return ErrPasskeyAcknowledgementExpired
		}
		if err := tx.QueryRowContext(ctx, `SELECT set_id FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' GROUP BY set_id ORDER BY MAX(id) DESC LIMIT 1`, userType, accountID).Scan(&setID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrPasskeyAcknowledgementInvalid
			}
			return fmt.Errorf("webauthn: load pending recovery-key set: %w", err)
		}
		digest, err := recoveryKeySetDigest(ctx, tx, userType, accountID, setID)
		if err != nil {
			return fmt.Errorf("webauthn: digest pending recovery-key set: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=?`, userType, accountID); err != nil {
			return fmt.Errorf("webauthn: replace prior acknowledgement: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,set_digest,expires_at) VALUES(?,?,?,'passkey',?,?,?,?)`, hex.EncodeToString(tokenHash[:]), userType, accountID, storedID, setID, digest, expiresAt); err != nil {
			return fmt.Errorf("webauthn: store pending acknowledgement: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	return token, nil
}

// ActivatePendingCredential consumes the acknowledgement and activates only
// the passkey bound to that acknowledgement ID.
func (s *WebAuthnService) ActivatePendingCredential(userID, acknowledgementID string) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(acknowledgementID) == "" {
		return ErrPasskeyAcknowledgementInvalid
	}
	tokenHash := sha256.Sum256([]byte(acknowledgementID))
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	var expired bool
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return ErrPasskeyAcknowledgementInvalid
	}
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var credentialID, setID, expectedDigest string
		var expiresAt int64
		err := tx.QueryRowContext(ctx, `SELECT credential_id,set_id,set_digest,expires_at FROM recovery_acknowledgements WHERE id_hash=? AND user_type=? AND user_id=? AND credential_kind='passkey' AND used_at IS NULL`, hex.EncodeToString(tokenHash[:]), userType, accountID).Scan(&credentialID, &setID, &expectedDigest, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPasskeyAcknowledgementInvalid
		}
		if err != nil {
			return fmt.Errorf("webauthn: load pending acknowledgement: %w", err)
		}
		if time.Now().UTC().Unix() >= expiresAt {
			expired = true
			return nil
		}
		actualDigest, err := recoveryKeySetDigest(ctx, tx, userType, accountID, setID)
		if err != nil {
			return fmt.Errorf("webauthn: verify pending recovery-key set: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(actualDigest), []byte(expectedDigest)) != 1 {
			return ErrPasskeyAcknowledgementInvalid
		}
		var setCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack'`, userType, accountID, setID).Scan(&setCount); err != nil || setCount == 0 {
			if err != nil {
				return fmt.Errorf("webauthn: verify pending recovery-key set: %w", err)
			}
			return ErrPasskeyAcknowledgementInvalid
		}
		result, err := tx.ExecContext(ctx, `UPDATE passkeys SET state='active',pending_expires_at=NULL WHERE user_type=? AND user_id=? AND id=? AND state='pending_ack' AND pending_expires_at>?`, userType, accountID, credentialID, time.Now().UTC().Unix())
		if err != nil {
			return fmt.Errorf("webauthn: activate acknowledged passkey: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("webauthn: check passkey activation: %w", err)
		}
		if count != 1 {
			return ErrPasskeyAcknowledgementInvalid
		}
		result, err = tx.ExecContext(ctx, `UPDATE recovery_keys SET state='active' WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack'`, userType, accountID, setID)
		if err != nil {
			return fmt.Errorf("webauthn: activate recovery-key set: %w", err)
		}
		if count, err := result.RowsAffected(); err != nil || count == 0 {
			if err != nil {
				return fmt.Errorf("webauthn: verify activated recovery-key set: %w", err)
			}
			return ErrPasskeyAcknowledgementInvalid
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id<>?`, userType, accountID, setID); err != nil {
			return fmt.Errorf("webauthn: replace prior recovery-key sets: %w", err)
		}
		result, err = tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at=? WHERE id_hash=? AND used_at IS NULL`, time.Now().UTC().Unix(), hex.EncodeToString(tokenHash[:]))
		if err != nil {
			return fmt.Errorf("webauthn: consume pending acknowledgement: %w", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return fmt.Errorf("webauthn: confirm acknowledgement consumption: %w", err)
			}
			return ErrPasskeyAcknowledgementInvalid
		}
		return nil
	})
	if err != nil {
		return err
	}
	if expired {
		return ErrPasskeyAcknowledgementExpired
	}
	return nil
}

var (
	ErrPasskeyAcknowledgementInvalid = errors.New("webauthn: invalid pending acknowledgement")
	ErrPasskeyAcknowledgementExpired = errors.New("webauthn: pending acknowledgement expired")
)

// BeginLogin starts an assertion ceremony for a specific user and returns the
// options to send to the browser and session data to persist until FinishLogin.
func (s *WebAuthnService) BeginLogin(userID, username string) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return nil, nil, err
	}
	userHandle, err := s.userHandle(userType, accountID)
	if err != nil {
		return nil, nil, fmt.Errorf("webauthn: load account handle: %w", err)
	}
	credentials, err := s.loadCredentials(userID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load credentials for login: %w", err)
	}

	if len(credentials) == 0 {
		return nil, nil, fmt.Errorf("no passkey credentials registered for user")
	}

	user := &webAuthnUser{
		id:          userHandle,
		name:        username,
		displayName: username,
		credentials: credentials,
	}

	options, sessionData, err := s.wauth.BeginLogin(user)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to begin WebAuthn login: %w", err)
	}
	options.Response.UserVerification = protocol.VerificationRequired
	sessionData.UserVerification = protocol.VerificationRequired

	return options, sessionData, nil
}

func (s *WebAuthnService) BeginDiscoverableLogin() (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	options, sessionData, err := s.wauth.BeginDiscoverableLogin()
	if err != nil {
		return nil, nil, fmt.Errorf("webauthn: begin discoverable login: %w", err)
	}
	options.Response.UserVerification = protocol.VerificationRequired
	sessionData.UserVerification = protocol.VerificationRequired
	return options, sessionData, nil
}

func (s *WebAuthnService) FinishDiscoverableLogin(sessionData *webauthn.SessionData, request *http.Request) (string, int64, error) {
	if sessionData == nil || request == nil || len(sessionData.UserID) != 0 {
		return "", 0, fmt.Errorf("webauthn: invalid discoverable login input")
	}
	accountKey := ""
	_, credential, err := s.wauth.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		credentialID := base64.RawURLEncoding.EncodeToString(rawID)
		var userType string
		var userID int64
		var storedHandle string
		lookupCtx, cancel := context.WithTimeout(request.Context(), 15*time.Second)
		err := s.store.UsersDB.QueryRowContext(lookupCtx, `SELECT p.user_type,p.user_id,u.user_handle FROM passkeys p JOIN webauthn_users u ON u.user_type=p.user_type AND u.user_id=p.user_id AND u.rp_id=p.rp_id WHERE p.credential_id=? AND p.rp_id=? AND p.state='active'`, credentialID, s.rpid).Scan(&userType, &userID, &storedHandle)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("webauthn: discoverable credential is not registered")
		}
		decodedHandle, err := base64.RawURLEncoding.DecodeString(storedHandle)
		if err != nil || !bytes.Equal(decodedHandle, userHandle) {
			return nil, fmt.Errorf("webauthn: discoverable credential owner does not match its user handle")
		}
		accountKey = webAuthnAccountKey(userType, userID)
		credentials, err := s.loadCredentials(accountKey)
		if err != nil {
			return nil, err
		}
		var username string
		table := "users"
		if userType == "admin" {
			table = "admins"
		}
		lookupCtx, cancel = context.WithTimeout(request.Context(), 5*time.Second)
		err = s.store.UsersDB.QueryRowContext(lookupCtx, `SELECT username FROM `+table+` WHERE id=?`, userID).Scan(&username)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("webauthn: discoverable account is unavailable")
		}
		return &webAuthnUser{id: append([]byte(nil), userHandle...), name: username, displayName: username, credentials: credentials}, nil
	}, *sessionData, request)
	if err != nil {
		if userType, userID, parseErr := parseWebAuthnAccountID(accountKey); parseErr == nil {
			return userType, userID, err
		}
		return "", 0, err
	}
	if err := cloneWarningError(credential); err != nil {
		return "", 0, err
	}
	userType, userID, err := parseWebAuthnAccountID(accountKey)
	if err != nil {
		return "", 0, err
	}
	if err := s.updateCredentialAfterLogin(accountKey, credential); err != nil {
		return "", 0, err
	}
	return userType, userID, nil
}

// BeginReauthentication issues an assertion challenge bound to the current
// API credential. The browser receives WebAuthn options; ceremony state and
// the credential binding remain server-side.
func (s *WebAuthnService) BeginReauthentication(userID, username, credentialFingerprint string) (string, *protocol.CredentialAssertion, error) {
	if strings.TrimSpace(credentialFingerprint) == "" {
		return "", nil, fmt.Errorf("webauthn: credential fingerprint is required")
	}
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return "", nil, err
	}
	options, sessionData, err := s.BeginLogin(userID, username)
	if err != nil {
		return "", nil, err
	}
	options.Response.UserVerification = protocol.VerificationRequired
	sessionData.UserVerification = protocol.VerificationRequired
	payload, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, fmt.Errorf("webauthn: encode reauthentication session: %w", err)
	}
	now := time.Now().UTC()
	challengeID := uuid.NewString()
	credentialBinding := sha256.Sum256([]byte(credentialFingerprint))
	bindingHash := hex.EncodeToString(credentialBinding[:])
	if err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE expires_at<=? OR used_at IS NOT NULL`, now.Unix()); err != nil {
			return fmt.Errorf("webauthn: remove expired reauthentication sessions: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_challenges(id,purpose,user_type,user_id,binding,challenge,rp_id,origin,session_data,expires_at) VALUES(?,'reauth',?,?,?,?,?,?,?,?)`,
			challengeID, userType, accountID, bindingHash, sessionData.Challenge, s.rpid, s.origin, payload, now.Add(webauthnSessionTTL).Unix()); err != nil {
			return fmt.Errorf("webauthn: store reauthentication session: %w", err)
		}
		return nil
	}); err != nil {
		return "", nil, err
	}
	return challengeID, options, nil
}

// VerifyReauthentication consumes the challenge bound to the authenticated
// credential before verifying the WebAuthn assertion and updating its counter.
func (s *WebAuthnService) VerifyReauthentication(userID, challengeID, credentialFingerprint string, assertion []byte, request *http.Request) error {
	if strings.TrimSpace(challengeID) == "" || strings.TrimSpace(credentialFingerprint) == "" || len(assertion) == 0 || request == nil {
		return fmt.Errorf("webauthn: invalid reauthentication assertion")
	}
	var credential struct {
		Response struct {
			ClientDataJSON string `json:"clientDataJSON"`
		} `json:"response"`
	}
	if err := json.Unmarshal(assertion, &credential); err != nil || credential.Response.ClientDataJSON == "" {
		return fmt.Errorf("webauthn: invalid reauthentication client data")
	}
	clientDataJSON, err := base64.RawURLEncoding.DecodeString(credential.Response.ClientDataJSON)
	if err != nil {
		clientDataJSON, err = base64.StdEncoding.DecodeString(credential.Response.ClientDataJSON)
	}
	if err != nil {
		return fmt.Errorf("webauthn: decode reauthentication client data: %w", err)
	}
	var clientData struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &clientData); err != nil || clientData.Type != "webauthn.get" || clientData.Challenge == "" || clientData.Origin != s.origin {
		return fmt.Errorf("webauthn: invalid reauthentication client data")
	}
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	credentialBinding := sha256.Sum256([]byte(credentialFingerprint))
	bindingHash := hex.EncodeToString(credentialBinding[:])
	var sessionData *webauthn.SessionData
	consumed := false
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,session_data,origin,rp_id FROM webauthn_challenges WHERE id=? AND user_type=? AND user_id=? AND purpose='reauth' AND binding=? AND used_at IS NULL AND expires_at>?`,
			challengeID, userType, accountID, bindingHash, time.Now().UTC().Unix())
		if err != nil {
			return fmt.Errorf("webauthn: find bound reauthentication challenge: %w", err)
		}
		type candidate struct {
			id, origin, rpID string
			payload          []byte
		}
		var candidates []candidate
		for rows.Next() {
			var item candidate
			if err := rows.Scan(&item.id, &item.payload, &item.origin, &item.rpID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("webauthn: read reauthentication challenge: %w", err)
			}
			candidates = append(candidates, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("webauthn: iterate reauthentication challenges: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("webauthn: close reauthentication challenges: %w", err)
		}
		for _, item := range candidates {
			if item.origin != s.origin || item.rpID != s.rpid {
				continue
			}
			var decoded webauthn.SessionData
			if json.Unmarshal(item.payload, &decoded) != nil || subtle.ConstantTimeCompare([]byte(decoded.Challenge), []byte(clientData.Challenge)) != 1 {
				continue
			}
			result, err := tx.ExecContext(ctx, `UPDATE webauthn_challenges SET used_at=? WHERE id=? AND user_type=? AND user_id=? AND purpose='reauth' AND binding=? AND used_at IS NULL AND expires_at>?`,
				time.Now().UTC().Unix(), item.id, userType, accountID, bindingHash, time.Now().UTC().Unix())
			if err != nil {
				return fmt.Errorf("webauthn: consume reauthentication challenge: %w", err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("webauthn: confirm challenge consumption: %w", err)
			}
			if count == 1 {
				sessionData = &decoded
				consumed = true
				break
			}
		}
		if !consumed {
			return fmt.Errorf("webauthn: reauthentication challenge is missing, expired, or bound to another credential")
		}
		return nil
	})
	if err != nil {
		return err
	}
	request.Body = http.NoBody
	request.Method = http.MethodPost
	request.Header.Set("Content-Type", "application/json")
	request.Body = io.NopCloser(bytes.NewReader(assertion))
	return s.FinishLogin(userID, sessionData, request)
}

// HasCredentials reports whether the account has at least one registered
// passkey. Admin account keys use the reserved `admin:<id>` namespace.
func (s *WebAuthnService) HasCredentials(userID string) (bool, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	var count int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'`, userType, accountID).Scan(&count); err != nil {
		return false, fmt.Errorf("webauthn: check credentials: %w", err)
	}
	return count > 0, nil
}

// HasPendingCredentials reports whether the account must acknowledge its
// one-time recovery keys before a newly registered passkey can be used.
func (s *WebAuthnService) HasPendingCredentials(userID string) (bool, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	var count int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`, userType, accountID, time.Now().UTC().Unix()).Scan(&count); err != nil {
		return false, fmt.Errorf("webauthn: check pending credentials: %w", err)
	}
	return count > 0, nil
}

// DiscardPendingEnrollment removes unconfirmed passkeys and their unused
// recovery keys when first-enrollment setup cannot be completed.
func (s *WebAuthnService) DiscardPendingEnrollment(userID string) error {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=?`, userType, accountID); err != nil {
			return fmt.Errorf("webauthn: remove pending acknowledgements: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type=? AND user_id=? AND state='pending_ack'`, userType, accountID); err != nil {
			return fmt.Errorf("webauthn: remove pending credentials: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack'`, userType, accountID); err != nil {
			return fmt.Errorf("webauthn: remove pending recovery-key set: %w", err)
		}
		return nil
	})
}

func parseWebAuthnAccountID(accountKey string) (string, int64, error) {
	accountType := "user"
	accountID := accountKey
	if strings.HasPrefix(accountKey, "admin:") {
		accountType = "admin"
		accountID = strings.TrimPrefix(accountKey, "admin:")
	}
	id, err := strconv.ParseInt(accountID, 10, 64)
	if err != nil || id <= 0 || (accountType == "admin" && accountID == "") {
		return "", 0, fmt.Errorf("webauthn: invalid account id")
	}
	return accountType, id, nil
}

func webAuthnAccountKey(userType string, userID int64) string {
	if userType == "admin" {
		return "admin:" + strconv.FormatInt(userID, 10)
	}
	return strconv.FormatInt(userID, 10)
}

func (s *WebAuthnService) userHandle(userType string, userID int64) ([]byte, error) {
	var handle string
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(readCtx, `SELECT user_handle FROM webauthn_users WHERE user_type=? AND user_id=? AND rp_id=?`, userType, userID, s.rpid).Scan(&handle)
	readCancel()
	if err == nil {
		decoded, err := base64.RawURLEncoding.DecodeString(handle)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("stored WebAuthn user handle is invalid")
		}
		return decoded, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	randomHandle := make([]byte, 32)
	if _, err := rand.Read(randomHandle); err != nil {
		return nil, fmt.Errorf("generate WebAuthn user handle: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(randomHandle)
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err = s.store.UsersDB.ExecContext(writeCtx, `INSERT INTO webauthn_users(user_type,user_id,rp_id,user_handle) VALUES(?,?,?,?)`, userType, userID, s.rpid, encoded)
	writeCancel()
	if err != nil {
		readCtx, readCancel = context.WithTimeout(context.Background(), 5*time.Second)
		queryErr := s.store.UsersDB.QueryRowContext(readCtx, `SELECT user_handle FROM webauthn_users WHERE user_type=? AND user_id=? AND rp_id=?`, userType, userID, s.rpid).Scan(&handle)
		readCancel()
		if queryErr != nil {
			return nil, errors.Join(err, queryErr)
		}
	}
	readCtx, readCancel = context.WithTimeout(context.Background(), 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(readCtx, `SELECT user_handle FROM webauthn_users WHERE user_type=? AND user_id=? AND rp_id=?`, userType, userID, s.rpid).Scan(&handle)
	readCancel()
	if err != nil {
		return nil, err
	}
	decoded, err := base64.RawURLEncoding.DecodeString(handle)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("stored WebAuthn user handle is invalid")
	}
	return decoded, nil
}

// FinishLogin validates the assertion response and updates the credential's
// sign counter and flags in the database.
func (s *WebAuthnService) FinishLogin(userID string, sessionData *webauthn.SessionData, r *http.Request) error {
	if sessionData == nil {
		return fmt.Errorf("webauthn: missing or expired login session")
	}
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	userHandle, err := s.userHandle(userType, accountID)
	if err != nil {
		return fmt.Errorf("webauthn: load account handle: %w", err)
	}
	credentials, err := s.loadCredentials(userID)
	if err != nil {
		return fmt.Errorf("failed to load credentials for finish login: %w", err)
	}

	user := &webAuthnUser{
		id:          userHandle,
		credentials: credentials,
	}

	updatedCredential, err := s.wauth.FinishLogin(user, *sessionData, r)
	if err != nil {
		return fmt.Errorf("WebAuthn login failed: %w", err)
	}

	// The go-webauthn library validates the signature but explicitly leaves
	// the accept-vs-reject decision on a non-increasing sign counter to the
	// Relying Party (see Authenticator.UpdateCounter doc comment). A sign
	// count that did not strictly increase beyond the previously stored
	// value is the WebAuthn spec's defined signal for a possible cloned
	// authenticator / replayed assertion, so it must be rejected here.
	if err := cloneWarningError(updatedCredential); err != nil {
		return err
	}

	return s.updateCredentialAfterLogin(userID, updatedCredential)
}

// cloneWarningError returns a non-nil error when cred's authenticator has
// been flagged by the WebAuthn library as possibly cloned, i.e. the sign
// counter returned by the authenticator did not strictly increase beyond
// the previously stored value. Rejecting on this flag is the mitigation
// for replayed or cloned-authenticator assertions per WebAuthn §7.2 step 17.
func cloneWarningError(cred *webauthn.Credential) error {
	if cred != nil && cred.Authenticator.CloneWarning {
		return fmt.Errorf("webauthn: possible cloned authenticator detected (sign counter did not increase)")
	}
	return nil
}

// GetCredentials returns all passkey credentials stored for userID.
func (s *WebAuthnService) GetCredentials(userID string) ([]PasskeyCredential, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT id,name,credential_id,aaguid,sign_count,credential_json,created_at,last_used FROM passkeys WHERE user_type=? AND user_id=? AND state='active' ORDER BY created_at DESC`, userType, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to query passkey credentials: %w", err)
	}
	var result []PasskeyCredential
	for rows.Next() {
		var pc PasskeyCredential
		var credentialJSON []byte
		var createdAt int64
		var lastUsed sql.NullInt64
		var aaguid sql.NullString

		err := rows.Scan(&pc.ID, &pc.Name, &pc.CredentialID, &aaguid, &pc.SignCount, &credentialJSON, &createdAt, &lastUsed)
		if err != nil {
			return nil, fmt.Errorf("failed to scan passkey credential: %w", errors.Join(err, rows.Close()))
		}
		if aaguid.Valid {
			pc.AAGUID = aaguid.String
		}
		var credential webauthn.Credential
		if err := json.Unmarshal(credentialJSON, &credential); err != nil {
			return nil, fmt.Errorf("failed to decode passkey credential: %w", errors.Join(err, rows.Close()))
		}
		pc.UserID = userID
		pc.SignCount = credential.Authenticator.SignCount
		pc.UserVerified = credential.Flags.UserVerified
		pc.BackupEligible = credential.Flags.BackupEligible
		pc.BackupState = credential.Flags.BackupState
		pc.CreatedAt = time.Unix(createdAt, 0).UTC()
		if lastUsed.Valid {
			last := time.Unix(lastUsed.Int64, 0).UTC()
			pc.LastUsed = &last
		}

		result = append(result, pc)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating passkey credentials: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close passkey credential rows: %w", err)
	}

	return result, nil
}

// DeleteCredential removes a passkey credential belonging to userID by its record ID.
func (s *WebAuthnService) DeleteCredential(userID, credentialID string) error {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	result, err := s.store.UsersDB.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type=? AND user_id=? AND id=?`, userType, accountID, credentialID)
	if err != nil {
		return fmt.Errorf("failed to delete passkey credential: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to confirm credential deletion: %w", err)
	}
	if rows == 0 {
		return ErrPasskeyNotFound
	}

	return nil
}

// DeleteCredentialWithMFA atomically checks that a required account retains
// an active factor before deleting its passkey.
func (s *WebAuthnService) DeleteCredentialWithMFA(userID, credentialID string, required bool, methodPolicy ...[]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var targetCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND id=? AND state='active'`, userType, accountID, credentialID).Scan(&targetCount); err != nil {
			return fmt.Errorf("check passkey ownership: %w", err)
		}
		if targetCount == 0 {
			return ErrPasskeyNotFound
		}
		if required {
			methods := []string{"totp", "passkey"}
			if len(methodPolicy) > 0 {
				methods = methodPolicy[0]
			}
			totpAllowed, passkeyAllowed := false, false
			for _, method := range methods {
				totpAllowed = totpAllowed || method == "totp"
				passkeyAllowed = passkeyAllowed || method == "passkey"
			}
			var totpCount, passkeyCount int
			if totpAllowed {
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active'`, userType, accountID).Scan(&totpCount); err != nil {
					return fmt.Errorf("check active TOTP factor: %w", err)
				}
			}
			if passkeyAllowed {
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active' AND id<>?`, userType, accountID, credentialID).Scan(&passkeyCount); err != nil {
					return fmt.Errorf("check remaining passkey factors: %w", err)
				}
			}
			if passkeyAllowed && totpCount == 0 && passkeyCount == 0 {
				return ErrLastMFAFactor
			}
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type=? AND user_id=? AND id=? AND state='active'`, userType, accountID, credentialID)
		if err != nil {
			return fmt.Errorf("delete passkey credential: %w", err)
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("confirm passkey deletion: %w", err)
		}
		if deleted == 0 {
			return ErrPasskeyNotFound
		}
		return nil
	})
}

// RenameCredential changes the display name of an active passkey owned by userID.
func (s *WebAuthnService) RenameCredential(userID, credentialID, name string) error {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("passkey name must be 1 to 64 characters without control characters")
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}
	result, err := s.store.UsersDB.ExecContext(ctx, `UPDATE passkeys SET name=? WHERE user_type=? AND user_id=? AND id=? AND state='active'`, name, userType, accountID, credentialID)
	if err != nil {
		return fmt.Errorf("failed to rename passkey: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to confirm passkey rename: %w", err)
	}
	if rows == 0 {
		return ErrPasskeyNotFound
	}
	return nil
}

// GenerateRecoveryKeys generates exactly 10 single-use recovery keys for userID,
// replaces any previously stored unused keys, and returns the plaintext keys
// (which must be shown to the user exactly once and never stored in plaintext).
//
// Format: {8-hex-chars}-{4-hex-chars}, e.g. "a1b2c3d4-e5f6".
// Stored as SHA-256 hex hashes; validated case-insensitively.
func (s *WebAuthnService) GenerateRecoveryKeys(userID string) ([]string, error) {
	plainKeys := make([]string, recoveryKeyCount)
	for i := range plainKeys {
		key, err := generateRecoveryKey()
		if err != nil {
			return nil, fmt.Errorf("failed to generate recovery key %d: %w", i+1, err)
		}
		plainKeys[i] = key
	}

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return nil, err
	}
	setID := uuid.NewString()

	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack'`, userType, accountID); err != nil {
			return fmt.Errorf("failed to clear prior pending recovery keys: %w", err)
		}
		for _, key := range plainKeys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'pending_ack')`, userType, accountID, setID, hashRecoveryKey(key)); err != nil {
				return fmt.Errorf("failed to insert recovery key: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return plainKeys, nil
}

// ValidateRecoveryKey checks whether key is a valid unused recovery key for
// userID, marks it used on success, and returns the remaining unused key count.
// Returns (false, 0, nil) when the key is simply invalid or already used.
func (s *WebAuthnService) ValidateRecoveryKey(userID, key string) (bool, error) {
	// Normalise to lowercase for case-insensitive comparison (per PART 34).
	key = strings.ToLower(strings.TrimSpace(key))
	hash := hashRecoveryKey(key)

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return false, err
	}

	valid := false
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var recordID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM recovery_keys WHERE user_type=? AND user_id=? AND key_hash=? AND state='active' AND used_at IS NULL`, userType, accountID, hash).Scan(&recordID); errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return fmt.Errorf("failed to query recovery key: %w", err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at=? WHERE id=? AND user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, time.Now().UTC().Unix(), recordID, userType, accountID)
		if err != nil {
			return fmt.Errorf("failed to mark recovery key as used: %w", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return nil
		}
		valid = true
		return nil
	})
	return valid, err
}

// GetRecoveryKeyCount returns the number of unused recovery keys remaining for userID.
func (s *WebAuthnService) GetRecoveryKeyCount(userID string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return 0, err
	}

	var count int
	err = s.store.UsersDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL`,
		userType, accountID,
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count recovery keys: %w", err)
	}

	return count, nil
}

// loadCredentials fetches all persisted WebAuthn credential records for userID.
func (s *WebAuthnService) loadCredentials(userID string) ([]webauthn.Credential, error) {
	return s.loadCredentialRows(userID, true)
}

func (s *WebAuthnService) loadAllCredentials(userID string) ([]webauthn.Credential, error) {
	return s.loadCredentialRows(userID, false)
}

func (s *WebAuthnService) loadCredentialRows(userID string, activeOnly bool) ([]webauthn.Credential, error) {
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	query := `SELECT credential_json FROM passkeys WHERE user_type=? AND user_id=?`
	if activeOnly {
		query += ` AND state='active'`
	}
	rows, err := s.store.UsersDB.QueryContext(ctx, query, userType, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to query credentials: %w", err)
	}
	var credentials []webauthn.Credential
	for rows.Next() {
		var credentialJSON []byte
		if err := rows.Scan(&credentialJSON); err != nil {
			return nil, fmt.Errorf("failed to scan credential blob: %w", errors.Join(err, rows.Close()))
		}

		var cred webauthn.Credential
		if err := json.Unmarshal(credentialJSON, &cred); err != nil {
			return nil, fmt.Errorf("failed to deserialise credential: %w", errors.Join(err, rows.Close()))
		}

		credentials = append(credentials, cred)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close credential rows: %w", err)
	}
	return credentials, nil
}

// saveCredential persists a newly-registered webauthn.Credential to the database.
func (s *WebAuthnService) saveCredential(userID, credentialName string, cred *webauthn.Credential, active bool) error {
	_, err := s.saveCredentialWithID(userID, credentialName, cred, active)
	return err
}

func (s *WebAuthnService) saveCredentialWithID(userID, credentialName string, cred *webauthn.Credential, active bool) (string, error) {
	blob, err := json.Marshal(cred)
	if err != nil {
		return "", fmt.Errorf("failed to serialise credential: %w", err)
	}

	aaguid := base64.StdEncoding.EncodeToString(cred.Authenticator.AAGUID)

	state := "pending_ack"
	if active {
		state = "active"
	}

	id := uuid.New().String()
	credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return "", err
	}
	transports, err := json.Marshal(cred.Transport)
	if err != nil {
		return "", fmt.Errorf("failed to serialize authenticator transports: %w", err)
	}
	expiresAt := any(nil)
	if state == "pending_ack" {
		expiresAt = time.Now().UTC().Add(passkeyAcknowledgementTTL).Unix()
	}

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	_, err = s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO passkeys(id,user_type,user_id,credential_id,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,name,created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, userType, accountID, credentialID, base64.StdEncoding.EncodeToString(cred.PublicKey), cred.Authenticator.SignCount, string(transports), aaguid, s.rpid, string(blob), state, expiresAt, credentialName, time.Now().UTC().Unix(),
	)
	if err != nil {
		return "", fmt.Errorf("failed to save passkey credential: %w", err)
	}

	return credentialID, nil
}

// updateCredentialAfterLogin updates the mutable credential fields (sign count,
// backup state, last-used timestamp) that may change on every successful assertion.
func (s *WebAuthnService) updateCredentialAfterLogin(userID string, cred *webauthn.Credential) error {
	blob, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("failed to serialise updated credential: %w", err)
	}

	credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
	userType, accountID, err := parseWebAuthnAccountID(userID)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	_, err = s.store.UsersDB.ExecContext(ctx,
		`UPDATE passkeys SET public_key=?,sign_count=?,credential_json=?,last_used=? WHERE user_type=? AND user_id=? AND credential_id=? AND state='active'`,
		base64.StdEncoding.EncodeToString(cred.PublicKey), cred.Authenticator.SignCount, string(blob), time.Now().UTC().Unix(), userType, accountID, credentialID,
	)
	if err != nil {
		return fmt.Errorf("failed to update credential after login: %w", err)
	}

	return nil
}

func validSHA256Hex(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func recoveryKeySetDigest(ctx context.Context, tx *sql.Tx, userType string, userID int64, setID string) (string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT key_hash FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id=? ORDER BY key_hash`, userType, userID, setID)
	if err != nil {
		return "", err
	}
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return "", errors.Join(err, rows.Close())
		}
		hashes = append(hashes, hash)
	}
	if err := rows.Err(); err != nil {
		return "", errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return "", err
	}
	if len(hashes) == 0 {
		return "", sql.ErrNoRows
	}
	sort.Strings(hashes)
	digest := sha256.Sum256([]byte(strings.Join(hashes, "\n")))
	return hex.EncodeToString(digest[:]), nil
}

// generateRecoveryKey returns one cryptographically random recovery key in the
// format "{8-hex-chars}-{4-hex-chars}" (e.g. "a1b2c3d4-e5f6").
func generateRecoveryKey() (string, error) {
	// 6 random bytes → 12 hex chars, split as 8+4.
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}

	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s", h[:8], h[8:]), nil
}

// hashRecoveryKey returns the lowercase hex SHA-256 of key (also lowercased
// first so comparison is always case-insensitive).
func hashRecoveryKey(key string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(key)))
	return hex.EncodeToString(sum[:])
}
