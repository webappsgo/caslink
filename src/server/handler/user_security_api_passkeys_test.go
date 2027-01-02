package handler

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestPasskeyBeginRegisterUnauthorizedErrorIsLocalized(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/begin-register?lang=fr", strings.NewReader(`{"current_password":"secret"}`))
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(f.handler.PasskeyBeginRegister)).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.unauthorized")) {
		t.Fatalf("unauthorized passkey response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIStartPasskeyRegistrationRejectsMethodExcludedByMFASettings(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-policy", "passkey-policy@caslink.test", "correct-horse-battery-staple")
	f.handler.config.Security.MFA.Methods = []string{"totp"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/passkeys/registration/start", strings.NewReader(`{"current_password":"correct-horse-battery-staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APIStartPasskeyRegistration(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "MFA_METHOD_NOT_ALLOWED") {
		t.Fatalf("passkey registration with disallowed method status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestAPIStartPasskeyRegistrationReturnsStoredChallenge(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-start", "passkey-start@caslink.test", "correct-horse-battery-staple")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/passkeys/registration/start", strings.NewReader(`{"current_password":"correct-horse-battery-staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APIStartPasskeyRegistration(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("start status = %d, body=%s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			ChallengeID string          `json:"challenge_id"`
			Options     json.RawMessage `json:"options"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode start response: %v", err)
	}
	if !body.OK || body.Data.ChallengeID == "" || len(body.Data.Options) == 0 {
		t.Fatalf("start response missing challenge or options: %+v", body)
	}
	var options struct {
		Challenge string          `json:"challenge"`
		PublicKey json.RawMessage `json:"publicKey"`
		RP        struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"rp"`
		User struct {
			Name string `json:"name"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body.Data.Options, &options); err != nil || options.Challenge == "" || len(options.PublicKey) != 0 {
		t.Fatalf("start response options must be the inner WebAuthn creation options: %s", body.Data.Options)
	}
	if options.RP.ID != "localhost" || options.RP.Name == "" || options.User.Name != user.Username {
		t.Fatalf("start response omitted WebAuthn entity fields: rp=%+v user=%+v", options.RP, options.User)
	}
	var storedUser int64
	var expiresAt int64
	if err := f.store.UsersDB.QueryRow(`SELECT user_id,expires_at FROM webauthn_challenges WHERE id=? AND user_type='user'`, body.Data.ChallengeID).Scan(&storedUser, &expiresAt); err != nil {
		t.Fatalf("challenge was not stored server-side: %v", err)
	}
	if storedUser != user.ID {
		t.Fatalf("challenge user = %d, want %d", storedUser, user.ID)
	}
	if time.Until(time.Unix(expiresAt, 0)) <= 0 || time.Until(time.Unix(expiresAt, 0)) > 5*time.Minute {
		t.Fatalf("challenge expiry %v is outside five-minute window", time.Unix(expiresAt, 0))
	}
}

func TestAPIStartPasskeyRegistrationRejectsInvalidPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-password", "passkey-password@caslink.test", "correct-horse-battery-staple")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/passkeys/registration/start", strings.NewReader(`{"current_password":"wrong-password"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APIStartPasskeyRegistration(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid password status = %d, want 401: %s", response.Code, response.Body.String())
	}
	var count int
	if err := f.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM webauthn_challenges`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("sessions after rejected password = %d, err=%v", count, err)
	}
}

func TestAPICompletePasskeyRegistrationConsumesChallenge(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-complete", "passkey-complete@caslink.test", "correct-horse-battery-staple")
	_, session, err := f.webauthnSvc.BeginRegistration(strconv.FormatInt(user.ID, 10), user.Username, user.Username)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	challengeID, err := f.webauthnSvc.StoreSessionWithBindingHash(strconv.FormatInt(user.ID, 10), session, strings.Repeat("0", 64))
	if err != nil {
		t.Fatalf("store registration challenge: %v", err)
	}
	body := `{"challenge_id":"` + challengeID + `","credential":{"id":"not-a-credential","type":"public-key","response":{}},"name":"Test key"}`
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/passkeys/registration/complete", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return withSecurityAPIOwner(r, user)
	}
	first := httptest.NewRecorder()
	f.handler.APICompletePasskeyRegistration(first, request())
	if first.Code != http.StatusBadRequest {
		t.Fatalf("invalid attestation status = %d, want 400: %s", first.Code, first.Body.String())
	}
	second := httptest.NewRecorder()
	f.handler.APICompletePasskeyRegistration(second, request())
	if second.Code != http.StatusBadRequest {
		t.Fatalf("replayed challenge status = %d, want 400: %s", second.Code, second.Body.String())
	}
	var usedAt sql.NullInt64
	if err := f.store.UsersDB.QueryRow(`SELECT used_at FROM webauthn_challenges WHERE id=?`, challengeID).Scan(&usedAt); err != nil || !usedAt.Valid {
		t.Fatalf("challenge was not marked consumed after completion attempts: used_at=%+v err=%v", usedAt, err)
	}
}

func TestAPIAcknowledgeRecoveryKeysRejectsUnknownID(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-ack", "passkey-ack@caslink.test", "correct-horse-battery-staple")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery-keys/ack", strings.NewReader(`{"acknowledgement_id":"unknown","acknowledged":true}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APIAcknowledgeRecoveryKeys(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("unknown acknowledgement status = %d, want 409: %s", response.Code, response.Body.String())
	}
}

func TestAPITOTPRecoveryKeysRequireSharedAcknowledgementID(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "totp-ack-api", "totp-ack-api@caslink.test", "correct-horse-battery-staple")
	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.totpService.StorePendingTOTPFor("user", user.ID, secret); err != nil {
		t.Fatal(err)
	}
	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	verifyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/verify", strings.NewReader(`{"code":"`+code+`"}`))
	verifyRequest = withSecurityAPIOwner(verifyRequest, user)
	verifyResponse := httptest.NewRecorder()
	f.handler.APITOTPVerify(verifyResponse, verifyRequest)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("TOTP verify status = %d, body=%s", verifyResponse.Code, verifyResponse.Body.String())
	}
	var verified struct {
		OK   bool `json:"ok"`
		Data struct {
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
			Status            string   `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verifyResponse.Body.Bytes(), &verified); err != nil {
		t.Fatal(err)
	}
	if !verified.OK || verified.Data.AcknowledgementID == "" || len(verified.Data.RecoveryKeys) != 10 || verified.Data.Status != "pending_ack" {
		t.Fatalf("unexpected TOTP verification response: %+v", verified)
	}
	if f.totpService.HasTOTP(user.ID) {
		t.Fatal("TOTP activated before recovery keys were acknowledged")
	}
	ackBody, err := json.Marshal(map[string]any{"acknowledgement_id": verified.Data.AcknowledgementID, "acknowledged": true})
	if err != nil {
		t.Fatal(err)
	}
	ackRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery-keys/ack", strings.NewReader(string(ackBody)))
	ackRequest = withSecurityAPIOwner(ackRequest, user)
	ackResponse := httptest.NewRecorder()
	f.handler.APIAcknowledgeRecoveryKeys(ackResponse, ackRequest)
	if ackResponse.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, ackResponse.Body.String()), `"status":"active"`) || !f.totpService.HasTOTP(user.ID) {
		t.Fatalf("TOTP acknowledgement status=%d body=%s enabled=%t", ackResponse.Code, ackResponse.Body.String(), f.totpService.HasTOTP(user.ID))
	}
	replayRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery-keys/ack", strings.NewReader(string(ackBody)))
	replayRequest = withSecurityAPIOwner(replayRequest, user)
	replayResponse := httptest.NewRecorder()
	f.handler.APIAcknowledgeRecoveryKeys(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusConflict {
		t.Fatalf("replayed TOTP acknowledgement status=%d, want 409", replayResponse.Code)
	}
}
