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
func (s *WebAuthnService) StoreSession(userID string, data *webauthn.SessionData) (string, error) {
	if strings.TrimSpace(userID) == "" || data == nil {
		return "", fmt.Errorf("webauthn: invalid ceremony session")
	}
	sessID := uuid.NewString()
	payload, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("webauthn: encode ceremony session: %w", err)
	}
	expires := time.Now().UTC().Add(webauthnSessionTTL).Unix()
	if _, err := s.store.UsersDB.Exec(`DELETE FROM webauthn_sessions WHERE expires_at <= ?`, time.Now().UTC().Unix()); err != nil {
		return "", fmt.Errorf("webauthn: prune ceremony sessions: %w", err)
	}
	if _, err := s.store.UsersDB.Exec(`DELETE FROM webauthn_sessions WHERE user_id=?`, userID); err != nil {
		return "", fmt.Errorf("webauthn: replace prior ceremony session: %w", err)
	}
	if _, err := s.store.UsersDB.Exec(`INSERT INTO webauthn_sessions(id,user_id,session_data,expires_at) VALUES(?,?,?,?)`, sessID, userID, payload, expires); err != nil {
		return "", fmt.Errorf("webauthn: persist ceremony session: %w", err)
	}
	return sessID, nil
}

// LoadSession retrieves and removes the WebAuthn ceremony session keyed by
// sessID. Returns (nil, "", nil) when the session does not exist or has expired.
func (s *WebAuthnService) LoadSession(sessID string) (*webauthn.SessionData, string, error) {
	if strings.TrimSpace(sessID) == "" {
		return nil, "", nil
	}
	var userID string
	var payload []byte
	var expires int64
	consumed := false
	err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT user_id,session_data,expires_at FROM webauthn_sessions WHERE id=?`, sessID).Scan(&userID, &payload, &expires); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return fmt.Errorf("webauthn: load ceremony session: %w", err)
		}
		result, err := tx.Exec(`DELETE FROM webauthn_sessions WHERE id=? AND expires_at>?`, sessID, time.Now().UTC().Unix())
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
	return &data, userID, nil
}

// WebAuthnSessionCookieAge is the Max-Age (seconds) to use for the ceremony cookie.
const WebAuthnSessionCookieAge = webauthnSessionCookieAge

// BeginRegistration starts a WebAuthn credential-creation ceremony and returns
// the options that must be delivered to the browser along with session data the
// caller must persist (e.g. in the HTTP session) until FinishRegistration.
func (s *WebAuthnService) BeginRegistration(userID, username, displayName string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	credentials, err := s.loadAllCredentials(userID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load credentials for registration: %w", err)
	}

	user := &webAuthnUser{
		id:          []byte(userID),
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

	options, sessionData, err := s.wauth.BeginRegistration(user, webauthn.WithExclusions(exclusions))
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
	credentials, err := s.loadAllCredentials(userID)
	if err != nil {
		return "", fmt.Errorf("failed to load credentials for finish registration: %w", err)
	}

	user := &webAuthnUser{
		id:          []byte(userID),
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
	credentialTable := passkeyCredentialTable(userID)
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var expired []string
		rows, err := tx.QueryContext(ctx, `SELECT credential_id FROM passkey_pending_acknowledgements WHERE user_id=? AND expires_at<=?`, userID, now.Unix())
		if err != nil {
			return fmt.Errorf("webauthn: inspect expired acknowledgements: %w", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("webauthn: read expired acknowledgement: %w", errors.Join(err, rows.Close()))
			}
			expired = append(expired, id)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("webauthn: iterate expired acknowledgement rows: %w", errors.Join(err, rows.Close()))
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("webauthn: close expired acknowledgement rows: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_pending_acknowledgements WHERE user_id=? AND expires_at<=?`, userID, now.Unix()); err != nil {
			return fmt.Errorf("webauthn: remove expired acknowledgements: %w", err)
		}
		for _, expiredID := range expired {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+credentialTable+` WHERE user_id=? AND credential_id=? AND active=0`, userID, expiredID); err != nil {
				return fmt.Errorf("webauthn: remove expired pending passkey: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO passkey_pending_acknowledgements(id_hash,user_id,credential_id,expires_at) VALUES(?,?,?,?)`, hex.EncodeToString(tokenHash[:]), userID, credentialID, now.Add(passkeyAcknowledgementTTL).Unix()); err != nil {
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
	credentialTable := passkeyCredentialTable(userID)
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var credentialID string
		var expiresAt int64
		err := tx.QueryRowContext(ctx, `SELECT credential_id,expires_at FROM passkey_pending_acknowledgements WHERE id_hash=? AND user_id=?`, hex.EncodeToString(tokenHash[:]), userID).Scan(&credentialID, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPasskeyAcknowledgementInvalid
		}
		if err != nil {
			return fmt.Errorf("webauthn: load pending acknowledgement: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_pending_acknowledgements WHERE id_hash=?`, hex.EncodeToString(tokenHash[:])); err != nil {
			return fmt.Errorf("webauthn: consume pending acknowledgement: %w", err)
		}
		if time.Now().UTC().Unix() >= expiresAt {
			expired = true
			_, err := tx.ExecContext(ctx, `DELETE FROM `+credentialTable+` WHERE user_id=? AND credential_id=? AND active=0`, userID, credentialID)
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE `+credentialTable+` SET active=1 WHERE user_id=? AND credential_id=? AND active=0`, userID, credentialID)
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
	credentials, err := s.loadCredentials(userID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load credentials for login: %w", err)
	}

	if len(credentials) == 0 {
		return nil, nil, fmt.Errorf("no passkey credentials registered for user")
	}

	user := &webAuthnUser{
		id:          []byte(userID),
		name:        username,
		displayName: username,
		credentials: credentials,
	}

	options, sessionData, err := s.wauth.BeginLogin(user)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to begin WebAuthn login: %w", err)
	}

	return options, sessionData, nil
}

// BeginReauthentication issues an assertion challenge bound to the current
// API credential. The browser receives WebAuthn options; ceremony state and
// the credential binding remain server-side.
func (s *WebAuthnService) BeginReauthentication(userID, username, credentialFingerprint string) (string, *protocol.CredentialAssertion, error) {
	if strings.TrimSpace(credentialFingerprint) == "" {
		return "", nil, fmt.Errorf("webauthn: credential fingerprint is required")
	}
	options, sessionData, err := s.BeginLogin(userID, username)
	if err != nil {
		return "", nil, err
	}
	payload, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, fmt.Errorf("webauthn: encode reauthentication session: %w", err)
	}
	fingerprintHash := sha256.Sum256([]byte(credentialFingerprint))
	now := time.Now().UTC()
	challengeID := uuid.NewString()
	if err := s.store.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM webauthn_sessions WHERE expires_at<=?`, now.Unix()); err != nil {
			return fmt.Errorf("webauthn: remove expired reauthentication sessions: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_sessions(id,user_id,session_data,expires_at,purpose,binding_hash,origin,rp_id) VALUES(?,?,?,?,?,?,?,?)`,
			challengeID, userID, payload, now.Add(webauthnSessionTTL).Unix(), "reauthentication", hex.EncodeToString(fingerprintHash[:]), s.origin, s.rpid); err != nil {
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
	fingerprintHash := sha256.Sum256([]byte(credentialFingerprint))
	var sessionData *webauthn.SessionData
	consumed := false
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, session_data, origin, rp_id FROM webauthn_sessions WHERE id=? AND user_id=? AND purpose=? AND binding_hash=? AND expires_at>?`,
			challengeID, userID, "reauthentication", hex.EncodeToString(fingerprintHash[:]), time.Now().UTC().Unix())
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
			result, err := tx.ExecContext(ctx, `DELETE FROM webauthn_sessions WHERE id=? AND user_id=? AND purpose=? AND binding_hash=? AND expires_at>?`,
				item.id, userID, "reauthentication", hex.EncodeToString(fingerprintHash[:]), time.Now().UTC().Unix())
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
	if strings.TrimSpace(userID) == "" {
		return false, fmt.Errorf("webauthn: empty account id")
	}
	table := passkeyCredentialTable(userID)
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	var count int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id=?`, userID).Scan(&count); err != nil {
		return false, fmt.Errorf("webauthn: check credentials: %w", err)
	}
	return count > 0, nil
}

// HasPendingCredentials reports whether the account must acknowledge its
// one-time recovery keys before a newly registered passkey can be used.
func (s *WebAuthnService) HasPendingCredentials(userID string) (bool, error) {
	if strings.TrimSpace(userID) == "" {
		return false, fmt.Errorf("webauthn: empty account id")
	}
	table := passkeyCredentialTable(userID)
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	var count int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id=? AND active=0`, userID).Scan(&count); err != nil {
		return false, fmt.Errorf("webauthn: check pending credentials: %w", err)
	}
	return count > 0, nil
}

// DiscardPendingEnrollment removes unconfirmed passkeys and their unused
// recovery keys when first-enrollment setup cannot be completed.
func (s *WebAuthnService) DiscardPendingEnrollment(userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("webauthn: empty account id")
	}
	table := passkeyCredentialTable(userID)
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id=? AND active=0`, userID).Scan(&pending); err != nil {
			return fmt.Errorf("webauthn: inspect pending credentials: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_pending_acknowledgements WHERE user_id=?`, userID); err != nil {
			return fmt.Errorf("webauthn: remove pending acknowledgements: %w", err)
		}
		if pending > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_id=? AND used=0`, userID); err != nil {
				return fmt.Errorf("webauthn: remove unused pending recovery keys: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_id=? AND active=0`, userID); err != nil {
			return fmt.Errorf("webauthn: remove pending credentials: %w", err)
		}
		return nil
	})
}

func passkeyCredentialTable(userID string) string {
	if strings.HasPrefix(userID, "admin:") {
		return "admin_passkey_credentials"
	}
	return "passkey_credentials"
}

// FinishLogin validates the assertion response and updates the credential's
// sign counter and flags in the database.
func (s *WebAuthnService) FinishLogin(userID string, sessionData *webauthn.SessionData, r *http.Request) error {
	if sessionData == nil {
		return fmt.Errorf("webauthn: missing or expired login session")
	}
	credentials, err := s.loadCredentials(userID)
	if err != nil {
		return fmt.Errorf("failed to load credentials for finish login: %w", err)
	}

	user := &webAuthnUser{
		id:          []byte(userID),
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
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	table := passkeyCredentialTable(userID)
	query := `SELECT id, user_id, credential_id, name, aaguid, sign_count,
	                 user_verified, backup_eligible, backup_state, created_at, last_used
	          FROM ` + table + `
		          WHERE user_id = ? AND active=1
	          ORDER BY created_at DESC`

	rows, err := s.store.UsersDB.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query passkey credentials: %w", err)
	}
	var result []PasskeyCredential
	for rows.Next() {
		var pc PasskeyCredential
		var userVerified, backupEligible, backupState int
		var lastUsed sql.NullTime

		err := rows.Scan(
			&pc.ID, &pc.UserID, &pc.CredentialID, &pc.Name, &pc.AAGUID,
			&pc.SignCount, &userVerified, &backupEligible, &backupState,
			&pc.CreatedAt, &lastUsed,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan passkey credential: %w", errors.Join(err, rows.Close()))
		}

		pc.UserVerified = userVerified != 0
		pc.BackupEligible = backupEligible != 0
		pc.BackupState = backupState != 0
		if lastUsed.Valid {
			pc.LastUsed = &lastUsed.Time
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
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	query := `DELETE FROM ` + passkeyCredentialTable(userID) + ` WHERE user_id = ? AND id = ?`
	result, err := s.store.UsersDB.ExecContext(ctx, query, userID, credentialID)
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

// RenameCredential changes the display name of an active passkey owned by userID.
func (s *WebAuthnService) RenameCredential(userID, credentialID, name string) error {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("passkey name must be 1 to 64 characters without control characters")
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()
	query := `UPDATE ` + passkeyCredentialTable(userID) + ` SET name=? WHERE user_id=? AND id=? AND active=1`
	result, err := s.store.UsersDB.ExecContext(ctx, query, name, userID, credentialID)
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

	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_id = ? AND used = 0`, userID); err != nil {
			return fmt.Errorf("failed to clear existing recovery keys: %w", err)
		}
		for _, key := range plainKeys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (id, user_id, key_hash, used, created_at) VALUES (?, ?, ?, 0, CURRENT_TIMESTAMP)`, uuid.New().String(), userID, hashRecoveryKey(key)); err != nil {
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

	valid := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var recordID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM recovery_keys WHERE user_id = ? AND key_hash = ? AND used = 0`, userID, hash).Scan(&recordID); err == sql.ErrNoRows {
			return nil
		} else if err != nil {
			return fmt.Errorf("failed to query recovery key: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used = 1, used_at = CURRENT_TIMESTAMP WHERE id = ?`, recordID); err != nil {
			return fmt.Errorf("failed to mark recovery key as used: %w", err)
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

	var count int
	err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_keys WHERE user_id = ? AND used = 0`,
		userID,
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count recovery keys: %w", err)
	}

	return count, nil
}

// loadCredentials fetches all persisted webauthn.Credential values for userID
// by deserialising the JSON blob stored in the public_key column.
func (s *WebAuthnService) loadCredentials(userID string) ([]webauthn.Credential, error) {
	return s.loadCredentialRows(userID, true)
}

func (s *WebAuthnService) loadAllCredentials(userID string) ([]webauthn.Credential, error) {
	return s.loadCredentialRows(userID, false)
}

func (s *WebAuthnService) loadCredentialRows(userID string, activeOnly bool) ([]webauthn.Credential, error) {
	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	query := `SELECT public_key FROM ` + passkeyCredentialTable(userID) + ` WHERE user_id = ?`
	if activeOnly {
		query += ` AND active=1`
	}
	rows, err := s.store.UsersDB.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query credentials: %w", err)
	}
	var credentials []webauthn.Credential
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return nil, fmt.Errorf("failed to scan credential blob: %w", errors.Join(err, rows.Close()))
		}

		var cred webauthn.Credential
		if err := json.Unmarshal(blob, &cred); err != nil {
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

	userVerified := 0
	if cred.Flags.UserVerified {
		userVerified = 1
	}

	backupEligible := 0
	if cred.Flags.BackupEligible {
		backupEligible = 1
	}

	backupState := 0
	if cred.Flags.BackupState {
		backupState = 1
	}
	activeValue := 0
	if active {
		activeValue = 1
	}

	id := uuid.New().String()
	credentialID := base64.URLEncoding.EncodeToString(cred.ID)

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	_, err = s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO `+passkeyCredentialTable(userID)+`
		 (id, user_id, credential_id, public_key, attestation_type, aaguid,
		  sign_count, user_verified, backup_eligible, backup_state, name, active, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		id, userID, credentialID, blob,
		cred.AttestationType, aaguid,
		cred.Authenticator.SignCount, userVerified, backupEligible, backupState,
		credentialName, activeValue,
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

	backupState := 0
	if cred.Flags.BackupState {
		backupState = 1
	}

	credentialID := base64.URLEncoding.EncodeToString(cred.ID)

	ctx, cancel := context.WithTimeout(context.Background(), recoveryKeyDBTimeout)
	defer cancel()

	_, err = s.store.UsersDB.ExecContext(ctx,
		`UPDATE `+passkeyCredentialTable(userID)+`
		 SET public_key = ?, sign_count = ?, backup_state = ?, last_used = CURRENT_TIMESTAMP
		 WHERE user_id = ? AND credential_id = ?`,
		blob, cred.Authenticator.SignCount, backupState, userID, credentialID,
	)
	if err != nil {
		return fmt.Errorf("failed to update credential after login: %w", err)
	}

	return nil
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
