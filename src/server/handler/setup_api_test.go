package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/service"
)

func newSetupAPITestHandler(t *testing.T) (*SetupAPIHandler, *service.AuthService, *service.TokenService, *config.ServerConfig, string) {
	t.Helper()
	st := newSchemaTestStore(t)
	auth := service.NewAuthService(st)
	tokens := service.NewTokenService(st)
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "admin"
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	configDir := securityFeatureTempDir(t)
	if err := config.SetSecretConfigValues(configDir, map[string]any{
		"security.encryption_key": cfg.Server.Security.EncryptionKey,
	}); err != nil {
		t.Fatalf("persist setup encryption key fixture: %v", err)
	}
	h := NewSetupAPIHandler(auth, tokens, cfg, configDir)
	h.SetStore(st)
	h.createAdminSession = func(w http.ResponseWriter, _ *http.Request, _ *service.Admin) error {
		http.SetCookie(w, &http.Cookie{Name: "admin_session", Value: "test-admin-session", Path: "/", HttpOnly: true})
		return nil
	}
	return h, auth, tokens, cfg, configDir
}

func setupAPIRequest(t *testing.T, h http.HandlerFunc, method, path string, body any, cookie *http.Cookie, secure bool) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("encode request body: %v", err)
		}
	}
	url := "http://example.test" + path
	if secure {
		url = "https://example.test" + path
	}
	r := httptest.NewRequest(method, url, bytes.NewReader(payload))
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.Header.Set("Authorization", "Bearer "+cookie.Value)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func setupAPIData(t *testing.T, w *httptest.ResponseRecorder) map[string]json.RawMessage {
	t.Helper()
	var response struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode API response %q: %v", w.Body.String(), err)
	}
	if !response.OK {
		t.Fatalf("API response was not successful: %s", w.Body.String())
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(response.Data, &data); err != nil {
		t.Fatalf("decode API data %q: %v", response.Data, err)
	}
	return data
}

func assertSetupSteps(t *testing.T, data map[string]json.RawMessage, want map[string]string) {
	t.Helper()
	if len(data) != 1 {
		t.Fatalf("setup status data fields = %v, want only steps", data)
	}
	var steps map[string]string
	if err := json.Unmarshal(data["steps"], &steps); err != nil {
		t.Fatalf("decode setup steps: %v", err)
	}
	if len(steps) != len(want) {
		t.Fatalf("setup steps = %#v, want exactly %#v", steps, want)
	}
	for name, state := range want {
		if steps[name] != state {
			t.Errorf("setup step %q = %q, want %q", name, steps[name], state)
		}
	}
}

func TestSetupCredentialsRecoveryAPIReplacesCredentialsAndAudits(t *testing.T) {
	ctx := context.Background()
	h, auth, tokens, _, configDir := newSetupAPITestHandler(t)
	if err := auth.CreatePrimaryAdmin(ctx, "steward", "Original-Password-123!", "root@caslink.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := tokens.CreateToken(ctx, adminID, "admin", "profile", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ServerDB.ExecContext(ctx, `INSERT INTO admin_sessions(id,token_hash,admin_id,expires_at) VALUES('recovery-session',?,?,?)`, fmt.Sprintf("%064x", 1), adminID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	setupToken, err := config.CreateSetupRecoveryTokenForScope(configDir, "credentials")
	if err != nil {
		t.Fatal(err)
	}
	auditLogDir := t.TempDir()
	appLogger, err := logger.New(auditLogDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	h.store.SetAuditLogger(appLogger)
	mismatch := setupAPIRequest(t, h.Recover, http.MethodPost, "/api/v1/server/admin/setup/recovery", map[string]string{"password": "Replacement-Password-456!", "confirm_password": "different-password"}, &http.Cookie{Value: setupToken}, false)
	if mismatch.Code != http.StatusUnprocessableEntity {
		t.Fatalf("recovery confirmation mismatch = %d, want 422: %s", mismatch.Code, mismatch.Body.String())
	}
	response := setupAPIRequest(t, h.Recover, http.MethodPost, "/api/v1/server/admin/setup/recovery", map[string]string{"password": "Replacement-Password-456!"}, &http.Cookie{Value: setupToken}, false)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("credentials recovery = %d, cache=%q, body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var replacement string
	if err := json.Unmarshal(setupAPIData(t, response)["token"], &replacement); err != nil || replacement == "" {
		t.Fatalf("recovery token = %q, err=%v", replacement, err)
	}
	if _, err := tokens.ValidateToken(ctx, oldToken); !errors.Is(err, service.ErrTokenRevoked) {
		t.Fatalf("old profile token error = %v, want revoked", err)
	}
	if _, err := tokens.ValidateToken(ctx, replacement); err != nil {
		t.Fatalf("replacement profile token validation failed: %v", err)
	}
	if _, pending, err := config.ReadSetupRecoveryMarker(configDir); err != nil || pending {
		t.Fatalf("recovery marker pending=%v err=%v after successful recovery", pending, err)
	}
	var sessions int
	if err := h.store.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("admin sessions remaining=%d err=%v", sessions, err)
	}
	if _, err := os.Stat(filepath.Join(auditLogDir, "audit.log")); err != nil {
		t.Fatalf("audit log missing: %v", err)
	}
}

func TestSetupAPIRejectsUnverifiedOrOutOfOrderSteps(t *testing.T) {
	h, _, _, _, configDir := newSetupAPITestHandler(t)
	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}

	status := setupAPIRequest(t, h.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, &http.Cookie{Value: setupToken}, false)
	if status.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status.Code, status.Body.String())
	}
	statusPayload := setupAPIData(t, status)
	assertSetupSteps(t, statusPayload, map[string]string{
		"account": "pending", "token": "pending", "config": "pending", "security": "pending", "services": "pending",
	})

	invalid := setupAPIRequest(t, h.Verify, http.MethodPost, "/api/v1/server/admin/setup/verify", nil, &http.Cookie{Value: "not-a-token"}, false)
	if invalid.Code != http.StatusUnauthorized {
		t.Fatalf("invalid setup token = %d, want 401", invalid.Code)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"account": h.Account, "token": h.Token, "config": h.SaveConfig,
		"security": h.Security, "services": h.Services, "complete": h.Complete,
	} {
		w := setupAPIRequest(t, handler, http.MethodPost, "/api/v1/server/admin/setup/"+name, map[string]string{}, nil, false)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s step = %d, want 401", name, w.Code)
		}
	}

	verified := setupAPIRequest(t, h.Verify, http.MethodPost, "/api/v1/server/admin/setup/verify", nil, &http.Cookie{Value: setupToken}, true)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify = %d, want 200: %s", verified.Code, verified.Body.String())
	}
	data := setupAPIData(t, verified)
	var verifiedValue bool
	if err := json.Unmarshal(data["verified"], &verifiedValue); err != nil || !verifiedValue {
		t.Fatalf("verified = %v, err=%v; want true", verifiedValue, err)
	}
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == "setup_session" {
			t.Fatalf("verify issued forbidden setup session cookie: %+v", cookie)
		}
	}
	progress := setupAPIRequest(t, h.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, &http.Cookie{Value: setupToken}, false)
	assertSetupSteps(t, setupAPIData(t, progress), map[string]string{
		"account": "pending", "token": "pending", "config": "pending", "security": "pending", "services": "pending",
	})

	for name, handler := range map[string]http.HandlerFunc{
		"token": h.Token, "config": h.SaveConfig,
		"security": h.Security, "services": h.Services, "complete": h.Complete,
	} {
		w := setupAPIRequest(t, handler, http.MethodPost, "/api/v1/server/admin/setup/"+name, map[string]string{}, &http.Cookie{Value: setupToken}, false)
		if w.Code != http.StatusConflict {
			t.Errorf("out-of-order %s step = %d, want 409: %s", name, w.Code, w.Body.String())
		}
	}

	replay := setupAPIRequest(t, h.Verify, http.MethodPost, "/api/v1/server/admin/setup/verify", nil, &http.Cookie{Value: setupToken}, false)
	if replay.Code != http.StatusOK {
		t.Errorf("resumed setup token verification = %d, want 200", replay.Code)
	}
}

func TestSetupAPITOTPEnrollmentUsesTheSetupBearerToken(t *testing.T) {
	adminHandler, auth, st := newAdminTestHandler(t)
	adminHandler.SetAdminTOTPServices(service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1), nil)
	tokens := service.NewTokenService(st)
	configDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "admin"
	setup := NewSetupAPIHandler(auth, tokens, cfg, configDir)
	setup.SetAdminHandler(adminHandler)
	setup.SetStore(st)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := tokens.CreateToken(t.Context(), adminID, "admin", "setup", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminTokenRecord, err := tokens.ValidateToken(t.Context(), adminToken)
	if err != nil {
		t.Fatal(err)
	}
	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}
	setup.mu.Lock()
	setup.state = &setupAPIState{adminID: adminID, token: adminToken, tokenID: adminTokenRecord.ID, tokenCreated: true, tokenAcknowledged: true}
	setup.verified = true
	if err := setup.persistSetupState(t.Context(), setup.state); err != nil {
		setup.mu.Unlock()
		t.Fatal(err)
	}
	setup.mu.Unlock()

	unauthorized := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/setup/totp/setup", strings.NewReader(`{}`))
	unauthorized.Header.Set("Content-Type", "application/json")
	unauthorized.Header.Set("Authorization", "Bearer invalid-token")
	unauthorizedResponse := httptest.NewRecorder()
	setup.TOTPSetup(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid setup bearer status=%d body=%s", unauthorizedResponse.Code, unauthorizedResponse.Body.String())
	}

	start := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/setup/totp/setup", strings.NewReader(`{}`))
	start.Header.Set("Content-Type", "application/json")
	start.Header.Set("Authorization", "Bearer "+setupToken)
	started := httptest.NewRecorder()
	setup.TOTPSetup(started, start)
	if started.Code != http.StatusOK {
		t.Fatalf("setup TOTP start status=%d body=%s", started.Code, started.Body.String())
	}
	var startEnvelope struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &startEnvelope); err != nil || startEnvelope.Data.Secret == "" {
		t.Fatalf("decode setup TOTP start secret: %v body=%s", err, started.Body.String())
	}
	code := computeTOTPCode(t, startEnvelope.Data.Secret, time.Now().Unix()/30)
	verify := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/setup/totp/verify", strings.NewReader(`{"code":"`+code+`"}`))
	verify.Header.Set("Content-Type", "application/json")
	verify.Header.Set("Authorization", "Bearer "+setupToken)
	verified := httptest.NewRecorder()
	setup.TOTPVerify(verified, verify)
	if verified.Code != http.StatusOK {
		t.Fatalf("setup TOTP verify status=%d body=%s", verified.Code, verified.Body.String())
	}
	var verifyEnvelope struct {
		Data struct {
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
			TOTPEnabled       bool     `json:"totp_enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &verifyEnvelope); err != nil || verifyEnvelope.Data.AcknowledgementID == "" || len(verifyEnvelope.Data.RecoveryKeys) == 0 || verifyEnvelope.Data.TOTPEnabled {
		t.Fatalf("decode pending TOTP response: %v body=%s", err, verified.Body.String())
	}
	ackBody, err := json.Marshal(map[string]any{"acknowledgement_id": verifyEnvelope.Data.AcknowledgementID, "acknowledged": true})
	if err != nil {
		t.Fatal(err)
	}
	resumed := NewSetupAPIHandler(auth, tokens, cfg, configDir)
	resumed.SetAdminHandler(adminHandler)
	resumed.SetStore(st)
	if response := setupAPIRequest(t, resumed.Verify, http.MethodPost, "/setup/verify", nil, &http.Cookie{Value: setupToken}, false); response.Code != http.StatusOK {
		t.Fatalf("resume setup before recovery-key acknowledgment: %d %s", response.Code, response.Body.String())
	}
	ack := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/setup/totp/recovery-keys/ack", bytes.NewReader(ackBody))
	ack.Header.Set("Content-Type", "application/json")
	ack.Header.Set("Authorization", "Bearer "+setupToken)
	acknowledged := httptest.NewRecorder()
	resumed.TOTPRecoveryKeysAck(acknowledged, ack)
	var enabled bool
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, adminID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if acknowledged.Code != http.StatusOK || !enabled {
		t.Fatalf("setup TOTP acknowledgement status=%d enabled=%t body=%s", acknowledged.Code, enabled, acknowledged.Body.String())
	}
}

func TestSetupAPICompletesOrderedSetupAndConsumesCredentials(t *testing.T) {
	h, auth, tokens, cfg, configDir := newSetupAPITestHandler(t)
	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}
	verified := setupAPIRequest(t, h.Verify, http.MethodPost, "/api/v1/server/admin/setup/verify", nil, &http.Cookie{Value: setupToken}, false)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify = %d: %s", verified.Code, verified.Body.String())
	}
	cookie := &http.Cookie{Value: setupToken}

	invalidAccount := setupAPIRequest(t, h.Account, http.MethodPost, "/api/v1/server/admin/setup/account", map[string]string{
		"username": "ab", "password": "SecurePassword123!", "confirm_password": "SecurePassword123!", "email": "invalid",
	}, cookie, false)
	if invalidAccount.Code != http.StatusBadRequest {
		t.Fatalf("invalid account = %d, want 400", invalidAccount.Code)
	}
	mismatchAccount := setupAPIRequest(t, h.Account, http.MethodPost, "/api/v1/server/admin/setup/account", map[string]string{
		"username": "steward", "password": "SecurePassword123!", "confirm_password": "different-password", "email": "steward@example.test",
	}, cookie, false)
	if mismatchAccount.Code != http.StatusUnprocessableEntity {
		t.Fatalf("account confirmation mismatch = %d, want 422", mismatchAccount.Code)
	}
	account := setupAPIRequest(t, h.Account, http.MethodPost, "/api/v1/server/admin/setup/account", map[string]string{
		"username": "steward", "password": "SecurePassword123!", "email": "steward@example.test",
	}, cookie, false)
	if account.Code != http.StatusCreated {
		t.Fatalf("create account = %d, want 201: %s", account.Code, account.Body.String())
	}
	progress := setupAPIRequest(t, h.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, cookie, false)
	assertSetupSteps(t, setupAPIData(t, progress), map[string]string{
		"account": "done", "token": "pending", "config": "pending", "security": "pending", "services": "pending",
	})

	resumed := NewSetupAPIHandler(auth, tokens, cfg, configDir)
	resumed.SetStore(h.store)
	resumeVerify := setupAPIRequest(t, resumed.Verify, http.MethodPost, "/api/v1/server/admin/setup/verify", nil, cookie, false)
	if resumeVerify.Code != http.StatusOK {
		t.Fatalf("verify after handler restart = %d, want 200: %s", resumeVerify.Code, resumeVerify.Body.String())
	}
	resumeStatus := setupAPIRequest(t, resumed.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, cookie, false)
	assertSetupSteps(t, setupAPIData(t, resumeStatus), map[string]string{
		"account": "done", "token": "pending", "config": "pending", "security": "pending", "services": "pending",
	})

	status := setupAPIRequest(t, h.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, nil, false)
	if status.Code != http.StatusUnauthorized {
		t.Fatalf("setup status without bearer token = %d, want 401", status.Code)
	}

	tokenResponse := setupAPIRequest(t, h.Token, http.MethodPost, "/api/v1/server/admin/setup/token", map[string]string{}, cookie, false)
	if tokenResponse.Code != http.StatusCreated {
		t.Fatalf("generate API token = %d, want 201: %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	tokenData := setupAPIData(t, tokenResponse)
	var apiToken string
	if err := json.Unmarshal(tokenData["token"], &apiToken); err != nil || !strings.HasPrefix(apiToken, "adm_") {
		t.Fatalf("generated API token = %q, err=%v; want an admin token", apiToken, err)
	}
	issuedRecord, err := tokens.ValidateToken(context.Background(), apiToken)
	if err != nil {
		t.Fatalf("generated API token is not valid: %v", err)
	}
	if err := tokens.RevokeToken(context.Background(), issuedRecord.ID, "admin", issuedRecord.OwnerID); err != nil {
		t.Fatalf("simulate prior interrupted token replacement: %v", err)
	}
	duplicateToken := setupAPIRequest(t, h.Token, http.MethodPost, "/api/v1/server/admin/setup/token", map[string]string{}, cookie, false)
	if duplicateToken.Code != http.StatusCreated {
		t.Fatalf("replacement API token generation = %d, want 201: %s", duplicateToken.Code, duplicateToken.Body.String())
	}
	var replacement string
	if err := json.Unmarshal(setupAPIData(t, duplicateToken)["token"], &replacement); err != nil || replacement == "" || replacement == apiToken {
		t.Fatalf("replacement API token = %q, err=%v; want a distinct token", replacement, err)
	}
	if _, err := tokens.ValidateToken(context.Background(), apiToken); err == nil {
		t.Error("superseded unacknowledged API token remains valid")
	}
	apiToken = replacement
	if _, err := tokens.ValidateToken(context.Background(), apiToken); err != nil {
		t.Fatalf("replacement API token is not valid: %v", err)
	}

	readOnlyTimezone := setupAPIRequest(t, h.SaveConfig, http.MethodPost, "/api/v1/server/admin/setup/config", map[string]string{
		"timezone": "Not/A_Timezone",
	}, cookie, false)
	if readOnlyTimezone.Code != http.StatusBadRequest {
		t.Fatalf("read-only timezone field = %d, want 400", readOnlyTimezone.Code)
	}
	initialTimezone := cfg.Server.Scheduler.Timezone
	savedConfig := setupAPIRequest(t, h.SaveConfig, http.MethodPost, "/api/v1/server/admin/setup/config", map[string]string{
		"app_name": "Caslink Test", "public_origin": "https://links.example.com", "mode": "production",
	}, cookie, false)
	if savedConfig.Code != http.StatusOK {
		t.Fatalf("save server config = %d, want 200: %s", savedConfig.Code, savedConfig.Body.String())
	}
	if cfg.Server.Branding.Title != "Caslink Test" || cfg.Server.PublicOrigin != "https://links.example.com" || cfg.Server.Mode != "production" || cfg.Server.Scheduler.Timezone != initialTimezone {
		t.Fatalf("server config was not applied: branding=%q public_origin=%q mode=%q timezone=%q", cfg.Server.Branding.Title, cfg.Server.PublicOrigin, cfg.Server.Mode, cfg.Server.Scheduler.Timezone)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatalf("saved server config file: %v", err)
	}

	securityMismatch := setupAPIRequest(t, h.Security, http.MethodPost, "/api/v1/server/admin/setup/security", map[string]any{
		"backup_password":  "test-backup-passphrase",
		"confirm_password": "different-password",
	}, cookie, false)
	if securityMismatch.Code != http.StatusUnprocessableEntity {
		t.Fatalf("security confirmation mismatch = %d, want 422: %s", securityMismatch.Code, securityMismatch.Body.String())
	}
	security := setupAPIRequest(t, h.Security, http.MethodPost, "/api/v1/server/admin/setup/security", map[string]any{
		"backup_password": "test-backup-passphrase",
	}, cookie, false)
	if security.Code != http.StatusOK {
		t.Fatalf("save security settings = %d, want 200: %s", security.Code, security.Body.String())
	}
	if !cfg.Server.Backup.Encryption.Enabled {
		t.Error("backup encryption should be enabled when a password is supplied")
	}
	loadedSetupConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("reload setup configuration: %v", err)
	}
	if !loadedSetupConfig.Server.Backup.Encryption.Enabled {
		t.Error("backup encryption setting was not persisted")
	}
	if secret, ok, err := config.GetSecretValue(configDir, "backup.encryption.password"); err != nil || !ok || !strings.HasPrefix(secret, "enc:v1:") {
		t.Errorf("stored backup password = %q, present=%v err=%v", secret, ok, err)
	} else {
		key, keyErr := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
		plaintext, decryptErr := config.DecryptSecretValue(key, secret)
		if keyErr != nil || decryptErr != nil || plaintext != "test-backup-passphrase" {
			t.Errorf("decrypted backup password = %q, key error=%v, decrypt error=%v", plaintext, keyErr, decryptErr)
		}
	}
	unenrolled2FA := setupAPIRequest(t, h.Security, http.MethodPost, "/api/v1/server/admin/setup/security", map[string]any{"two_factor": true}, cookie, false)
	if unenrolled2FA.Code != http.StatusConflict {
		t.Errorf("setup accepted unverified TOTP = %d, want 409: %s", unenrolled2FA.Code, unenrolled2FA.Body.String())
	}
	cfg.Server.SSL = config.SSLConfig{Enabled: true, LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Email: "admin@example.test", Challenge: "http-01", Staging: true}}
	services := setupAPIRequest(t, h.Services, http.MethodPost, "/api/v1/server/admin/setup/services", map[string]any{}, cookie, false)
	if services.Code != http.StatusOK {
		t.Fatalf("save optional services = %d, want 200: %s", services.Code, services.Body.String())
	}
	if !cfg.Server.SSL.Enabled || !cfg.Server.SSL.LetsEncrypt.Enabled || cfg.Server.SSL.LetsEncrypt.Email != "admin@example.test" || !cfg.Server.SSL.LetsEncrypt.Staging {
		t.Errorf("setup services changed existing HTTPS configuration: %+v", cfg.Server.SSL)
	}
	updatedServices := setupAPIRequest(t, h.Services, http.MethodPost, "/api/v1/server/admin/setup/services", map[string]any{
		"https_enabled": false, "letsencrypt_staging": false,
	}, cookie, false)
	if updatedServices.Code != http.StatusOK {
		t.Fatalf("update existing TLS settings = %d, want 200: %s", updatedServices.Code, updatedServices.Body.String())
	}
	if cfg.Server.SSL.Enabled || !cfg.Server.SSL.LetsEncrypt.Enabled || cfg.Server.SSL.LetsEncrypt.Staging {
		t.Errorf("setup did not apply only submitted TLS keys: %+v", cfg.Server.SSL)
	}
	unsupportedServiceSetting := setupAPIRequest(t, h.Services, http.MethodPost, "/api/v1/server/admin/setup/services", map[string]any{"multi_user": true}, cookie, false)
	if unsupportedServiceSetting.Code != http.StatusBadRequest {
		t.Errorf("setup services accepted an unsupported setting = %d, want 400", unsupportedServiceSetting.Code)
	}

	complete := setupAPIRequest(t, h.Complete, http.MethodPost, "/api/v1/server/admin/setup/complete", map[string]string{}, cookie, false)
	if complete.Code != http.StatusOK {
		t.Fatalf("complete setup = %d, want 200: %s", complete.Code, complete.Body.String())
	}
	var completion struct {
		Complete  bool   `json:"complete"`
		LoginPath string `json:"login_path"`
	}
	if err := json.Unmarshal(setupAPIData(t, complete)["complete"], &completion.Complete); err != nil || !completion.Complete {
		t.Fatalf("completion flag = %v, err=%v; want true", completion.Complete, err)
	}
	if err := json.Unmarshal(setupAPIData(t, complete)["login_path"], &completion.LoginPath); err != nil || completion.LoginPath != "/server/auth/login" {
		t.Fatalf("login path = %q, err=%v; want /server/auth/login", completion.LoginPath, err)
	}
	cleared := complete.Result().Cookies()
	var adminSession bool
	for _, cookie := range cleared {
		if cookie.Name == "admin_session" && cookie.Value == "test-admin-session" {
			adminSession = true
		}
	}
	if adminSession || len(cleared) != 0 {
		t.Errorf("setup completion must not create a browser session or cookies, got: %+v", cleared)
	}
	if config.ValidateSetupToken(configDir, setupToken) {
		t.Error("setup token remains valid after completion")
	}
	completedStatus := setupAPIRequest(t, h.Status, http.MethodGet, "/api/v1/server/admin/setup", nil, &http.Cookie{Value: setupToken}, false)
	if completedStatus.Code != http.StatusUnauthorized {
		t.Errorf("completed setup status accepted consumed token: status=%d body=%s", completedStatus.Code, completedStatus.Body.String())
	}
	if _, err := auth.PrimaryAdminID(context.Background()); err != nil {
		t.Errorf("primary admin was not persisted: %v", err)
	}
	afterComplete := setupAPIRequest(t, h.Complete, http.MethodPost, "/api/v1/server/admin/admin/setup/complete", map[string]string{}, cookie, false)
	if afterComplete.Code != http.StatusUnauthorized {
		t.Errorf("completed setup session reused: got %d, want 401", afterComplete.Code)
	}
}

func TestSetupAPIReplacesUnacknowledgedTokenAfterRestart(t *testing.T) {
	h, auth, tokens, _, configDir := newSetupAPITestHandler(t)
	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}
	credential := &http.Cookie{Value: setupToken}
	if response := setupAPIRequest(t, h.Verify, http.MethodPost, "/setup/verify", nil, credential, false); response.Code != http.StatusOK {
		t.Fatalf("verify setup token: %d %s", response.Code, response.Body.String())
	}
	account := setupAPIRequest(t, h.Account, http.MethodPost, "/setup/account", map[string]string{
		"username": "steward", "email": "steward@example.test", "password": "SecurePassword123!", "confirm_password": "SecurePassword123!",
	}, credential, false)
	if account.Code != http.StatusCreated {
		t.Fatalf("create primary admin: %d %s", account.Code, account.Body.String())
	}
	first := setupAPIRequest(t, h.Token, http.MethodPost, "/setup/token", map[string]string{}, credential, false)
	if first.Code != http.StatusCreated {
		t.Fatalf("create initial setup token: %d %s", first.Code, first.Body.String())
	}
	var firstToken string
	if err := json.Unmarshal(setupAPIData(t, first)["token"], &firstToken); err != nil || firstToken == "" {
		t.Fatalf("decode initial setup token: %v", err)
	}

	resumed := NewSetupAPIHandler(auth, tokens, h.cfg, configDir)
	resumed.SetStore(h.store)
	if response := setupAPIRequest(t, resumed.Verify, http.MethodPost, "/setup/verify", nil, credential, false); response.Code != http.StatusOK {
		t.Fatalf("resume setup after restart: %d %s", response.Code, response.Body.String())
	}
	second := setupAPIRequest(t, resumed.Token, http.MethodPost, "/setup/token", map[string]string{}, credential, false)
	if second.Code != http.StatusCreated {
		t.Fatalf("replace lost setup token after restart: %d %s", second.Code, second.Body.String())
	}
	var replacement string
	if err := json.Unmarshal(setupAPIData(t, second)["token"], &replacement); err != nil || replacement == "" || replacement == firstToken {
		t.Fatalf("replacement token = %q, err=%v", replacement, err)
	}
	if _, err := tokens.ValidateToken(context.Background(), firstToken); err == nil {
		t.Fatal("lost, unacknowledged setup token remained valid after replacement")
	}
}
