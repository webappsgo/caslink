package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminSelfReauthenticationPasskeyChallengeBindsSession(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	webauthnService, err := service.NewWebAuthnService(st, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("create WebAuthn service: %v", err)
	}
	h.SetWebAuthnService(webauthnService)
	adminRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	adminRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(adminRequest)
	if admin == nil {
		t.Fatal("admin session was not resolved")
	}
	credential, err := json.Marshal(webauthn.Credential{ID: []byte("admin-passkey"), PublicKey: []byte("test-public-key"), AttestationType: "none"})
	if err != nil {
		t.Fatalf("encode passkey fixture: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admin_passkey_credentials (id,user_id,credential_id,public_key,name,active) VALUES(?,?,?,?,?,1)`, "test-passkey", adminPasskeyUserID(admin.ID), "admin-passkey", credential, "Test passkey"); err != nil {
		t.Fatalf("insert active passkey fixture: %v", err)
	}
	fingerprint := strings.Repeat("f", 64)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/steward/profile/security/reauthenticate/passkey/challenge", nil)
	request.AddCookie(cookie)
	request = withChiParam(request, "admin_username", "steward")
	request = request.WithContext(context.WithValue(request.Context(), CredentialFingerprintContextKey, fingerprint))
	response := httptest.NewRecorder()
	h.AdminSelfReauthenticationPasskeyChallenge(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("challenge status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		ChallengeID string         `json:"challenge_id"`
		PublicKey   map[string]any `json:"public_key"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode challenge response: %v", err)
	}
	if body.ChallengeID == "" || body.PublicKey["challenge"] == nil {
		t.Fatalf("incomplete challenge response: %+v", body)
	}
	fingerprintHash := sha256.Sum256([]byte(fingerprint))
	var userID, purpose, bindingHash, origin, rpID string
	var expiresAt int64
	if err := st.UsersDB.QueryRowContext(request.Context(), `SELECT user_id,purpose,binding_hash,origin,rp_id,expires_at FROM webauthn_sessions WHERE id=?`, body.ChallengeID).Scan(&userID, &purpose, &bindingHash, &origin, &rpID, &expiresAt); err != nil {
		t.Fatalf("read challenge session: %v", err)
	}
	if userID != adminPasskeyUserID(admin.ID) || purpose != "reauthentication" || bindingHash != hex.EncodeToString(fingerprintHash[:]) || origin != "http://localhost" || rpID != "localhost" {
		t.Fatalf("challenge binding = user:%q purpose:%q fingerprint:%q origin:%q rp:%q", userID, purpose, bindingHash, origin, rpID)
	}
	if expiresAt <= time.Now().Unix() || expiresAt > time.Now().Add(6*time.Minute).Unix() {
		t.Fatalf("challenge expiry %d is outside the expected five-minute window", expiresAt)
	}
}
