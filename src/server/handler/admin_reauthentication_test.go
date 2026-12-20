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
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES(?,?,'admin',?,?,?,'localhost',?,'active')`, "test-passkey", "YWRtaW4tcGFzc2tleQ", admin.ID, "Test passkey", "dGVzdC1wdWJsaWMta2V5", credential); err != nil {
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
	var userID int64
	var purpose, bindingHash, origin, rpID string
	var expiresAt int64
	if err := st.UsersDB.QueryRowContext(request.Context(), `SELECT user_id,purpose,binding,rp_id,origin,expires_at FROM webauthn_challenges WHERE id=?`, body.ChallengeID).Scan(&userID, &purpose, &bindingHash, &rpID, &origin, &expiresAt); err != nil {
		t.Fatalf("read challenge session: %v", err)
	}
	if userID != admin.ID || purpose != "reauth" || bindingHash != hex.EncodeToString(fingerprintHash[:]) || origin != "http://localhost" || rpID != "localhost" {
		t.Fatalf("challenge binding = user:%d purpose:%q fingerprint:%q origin:%q rp:%q", userID, purpose, bindingHash, origin, rpID)
	}
	if expiresAt <= time.Now().Unix() || expiresAt > time.Now().Add(6*time.Minute).Unix() {
		t.Fatalf("challenge expiry %d is outside the expected five-minute window", expiresAt)
	}
}
