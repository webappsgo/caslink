package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

type setupAPIState struct {
	adminID               int64
	accountCreated        bool
	token                 string
	tokenCreated          bool
	tokenID               int64
	tokenAcknowledged     bool
	configSaved           bool
	securitySaved         bool
	servicesSaved         bool
	totpRecoveryKeys      []string
	totpAcknowledgementID string
}

// SetupStatusResponse is the data object for the authenticated setup status route.
type SetupStatusResponse struct {
	Steps map[string]string `json:"steps"`
}

type setupTOTPContextKey struct{}

func isSetupTOTPRequest(ctx context.Context) bool {
	return ctx.Value(setupTOTPContextKey{}) == true
}

// SetupAPIHandler implements the unauthenticated, setup-token protected first-run API.
type SetupAPIHandler struct {
	auth               *service.AuthService
	tokens             *service.TokenService
	adminHandler       *AdminHandler
	createAdminSession func(http.ResponseWriter, *http.Request, *service.Admin) error
	cfg                *config.ServerConfig
	configDir          string
	store              *store.Store
	mu                 sync.Mutex
	state              *setupAPIState
	verified           bool
}

// NewSetupAPIHandler creates the first-run API handler.
func NewSetupAPIHandler(auth *service.AuthService, tokens *service.TokenService, cfg *config.ServerConfig, configDir string) *SetupAPIHandler {
	return &SetupAPIHandler{auth: auth, tokens: tokens, cfg: cfg, configDir: configDir}
}

// SetAdminSessionCreator installs the same browser-session path used by admin sign-in.
func (h *SetupAPIHandler) SetAdminHandler(admin *AdminHandler) {
	h.adminHandler = admin
	if admin == nil {
		h.createAdminSession = nil
		return
	}
	h.createAdminSession = func(w http.ResponseWriter, r *http.Request, account *service.Admin) error {
		return admin.createAdminSession(w, r, account, false)
	}
}

func (h *SetupAPIHandler) SetStore(st *store.Store) { h.store = st }

func (h *SetupAPIHandler) clusterMode() bool {
	return h.store != nil && h.store.ClusterEnabled()
}

func (h *SetupAPIHandler) recoveryMarker(ctx context.Context) (config.SetupRecoveryMarker, bool, error) {
	if h.clusterMode() {
		return service.NewClusterService(h.store).SetupRecoveryMarker(ctx)
	}
	return config.ReadSetupRecoveryMarker(h.configDir)
}

func (h *SetupAPIHandler) setupTokenValid(ctx context.Context, token string) bool {
	if h.clusterMode() {
		marker, pending, err := h.recoveryMarker(ctx)
		if err != nil {
			return false
		}
		if pending {
			return config.ValidateSetupTokenHash(marker.Hash, token)
		}
		needed, err := h.auth.NeedsSetup(ctx)
		if err != nil || !needed {
			return false
		}
	}
	return config.ValidateSetupToken(h.configDir, token)
}

func (h *SetupAPIHandler) removeRecoveryMarker(ctx context.Context) error {
	if h.clusterMode() {
		return service.NewClusterService(h.store).DeleteSetupRecoveryMarker(ctx)
	}
	return config.RemoveSetupRecoveryToken(h.configDir)
}

func (h *SetupAPIHandler) loadSetupState(ctx context.Context) (*setupAPIState, error) {
	if h.store == nil {
		return nil, nil
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	state := &setupAPIState{}
	err := h.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		return q.QueryRowContext(queryCtx, `SELECT admin_id,account_created,token_created,token_id,token_acknowledged,config_saved,security_saved,services_saved FROM setup_progress WHERE id='server'`).Scan(
			&state.adminID, &state.accountCreated, &state.tokenCreated, &state.tokenID, &state.tokenAcknowledged, &state.configSaved, &state.securitySaved, &state.servicesSaved)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return state, nil
}

func (h *SetupAPIHandler) persistSetupState(ctx context.Context, state *setupAPIState) error {
	if h.store == nil {
		return nil
	}
	return h.store.Write(ctx, store.ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO setup_progress(id,admin_id,account_created,token_created,token_id,token_acknowledged,config_saved,security_saved,services_saved,updated_at) VALUES('server',?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET admin_id=excluded.admin_id,account_created=excluded.account_created,token_created=excluded.token_created,token_id=excluded.token_id,token_acknowledged=excluded.token_acknowledged,config_saved=excluded.config_saved,security_saved=excluded.security_saved,services_saved=excluded.services_saved,updated_at=excluded.updated_at`, state.adminID, state.accountCreated, state.tokenCreated, state.tokenID, state.tokenAcknowledged, state.configSaved, state.securitySaved, state.servicesSaved, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	})
}

func (h *SetupAPIHandler) Status(w http.ResponseWriter, r *http.Request) {
	token := setupBearerToken(r)
	if token == "" || !h.setupTokenValid(r.Context(), token) {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.token_invalid"))
		return
	}
	_, err := h.auth.NeedsSetup(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	h.mu.Lock()
	state := h.state
	h.mu.Unlock()
	if state == nil {
		state, err = h.loadSetupState(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
	}
	steps := map[string]string{"account": "pending", "token": "pending", "config": "pending", "security": "pending", "services": "pending"}
	if state != nil {
		for step, done := range map[string]bool{"account": state.accountCreated, "token": state.tokenCreated, "config": state.configSaved, "security": state.securitySaved, "services": state.servicesSaved} {
			if done {
				steps[step] = "done"
			}
		}
	}
	respondJSON(w, http.StatusOK, SetupStatusResponse{Steps: steps})
}

func setupStateStep(state *setupAPIState) string {
	switch {
	case !state.accountCreated:
		return "account"
	case !state.tokenCreated:
		return "token"
	case !state.configSaved:
		return "config"
	case !state.securitySaved:
		return "security"
	case !state.servicesSaved:
		return "services"
	default:
		return "complete"
	}
}

func (h *SetupAPIHandler) Verify(w http.ResponseWriter, r *http.Request) {
	token := setupBearerToken(r)
	h.mu.Lock()
	if !h.setupTokenValid(r.Context(), token) {
		h.mu.Unlock()
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.token_invalid"))
		return
	}
	marker, recoveryPending, markerErr := h.recoveryMarker(r.Context())
	if markerErr != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	if recoveryPending {
		h.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		if marker.Scope == "credentials" {
			respondJSON(w, http.StatusOK, map[string]any{"verified": true, "recovery_scope": marker.Scope})
			return
		}
		if err := h.appendRecoveryAudit(r, "admin.restore_verified", marker.Hash); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
		if err := h.removeRecoveryMarker(r.Context()); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]bool{"verified": true})
		return
	}
	needed, err := h.auth.NeedsSetup(r.Context())
	if err != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	state, loadErr := h.loadSetupState(r.Context())
	if loadErr != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	if state == nil {
		if !needed {
			adminID, adminErr := h.auth.PrimaryAdminID(r.Context())
			if adminErr != nil {
				h.mu.Unlock()
				respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.already_complete"))
				return
			}
			state = &setupAPIState{adminID: adminID, accountCreated: true}
		} else {
			state = &setupAPIState{}
		}
		if err := h.persistSetupState(r.Context(), state); err != nil {
			h.mu.Unlock()
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
	}
	h.state = state
	h.verified = true
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

// Recover replaces the primary administrator credentials under a credentials recovery marker.
func (h *SetupAPIHandler) Recover(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	marker, pending, err := h.recoveryMarker(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	token := setupBearerToken(r)
	if token == "" || !h.setupTokenValid(r.Context(), token) {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.token_invalid"))
		return
	}
	if !pending || marker.Scope != "credentials" {
		respondErrorCode(w, http.StatusConflict, "SETUP_STEP_ORDER", i18n.Tr(r, "setup.api.session_required"))
		return
	}
	var in struct {
		Password        string          `json:"password"`
		ConfirmPassword json.RawMessage `json:"confirm_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || in.Password == "" || decoder.Decode(&struct{}{}) != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.invalid_request"))
		return
	}
	if in.ConfirmPassword != nil && !passwordConfirmationMatches(in.ConfirmPassword, in.Password) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if reason := NewSetupHandler(h.auth, h.cfg, "").validatePassword(in.Password, i18n.LangFromContext(r.Context())); reason != "" {
		respondError(w, http.StatusBadRequest, reason)
		return
	}
	var recoveryClaim string
	if h.clusterMode() {
		var won bool
		recoveryClaim, won, err = service.NewClusterService(h.store).ClaimSetupRecovery(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
		if !won {
			respondErrorCode(w, http.StatusConflict, "SETUP_STEP_ORDER", i18n.Tr(r, "setup.api.session_required"))
			return
		}
		defer func() {
			if recoveryClaim != "" {
				_ = service.NewClusterService(h.store).ReleaseSetupRecoveryClaim(context.Background(), recoveryClaim)
			}
		}()
	}
	adminID, profileToken, err := h.auth.RecoverPrimaryAdminCredentials(r.Context(), in.Password)
	if err != nil {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.primary_admin_create_failed"))
		return
	}
	if err := h.auth.DeleteAdminSessions(r.Context(), adminID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	if err := h.appendRecoveryAudit(r, "admin.credentials_recovered", marker.Hash); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	if marker.ReplacesRestore {
		if err := h.appendRecoveryAudit(r, "admin.restore_verified", marker.Hash); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
			return
		}
	}
	if err := h.removeRecoveryMarker(r.Context()); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.status_unavailable"))
		return
	}
	recoveryClaim = ""
	respondJSON(w, http.StatusOK, map[string]string{"token": profileToken})
}

func (h *SetupAPIHandler) appendRecoveryAudit(r *http.Request, event, reference string) error {
	if h.store == nil || h.store.AuditLogger() == nil || len(reference) < 12 {
		return errors.New("recovery audit log is unavailable")
	}
	_, err := h.store.AuditLogger().AppendAudit(logger.AuditEvent{Event: event, Category: "admin", Actor: logger.AuditActor{Type: "system"}, Details: map[string]string{"recovery_ref": reference[:12]}, Result: "success", Source: "api"})
	return err
}

func (h *SetupAPIHandler) Account(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	if state.accountCreated {
		h.mu.Unlock()
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.already_complete"))
		return
	}
	h.mu.Unlock()
	var in struct {
		Username        string          `json:"username"`
		Password        string          `json:"password"`
		ConfirmPassword json.RawMessage `json:"confirm_password"`
		Email           string          `json:"email"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.invalid_request"))
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	in.Email = strings.TrimSpace(in.Email)
	if len(in.Username) < 3 || len(in.Username) > 64 || in.Password == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.username_password_required"))
		return
	}
	if in.ConfirmPassword != nil && !passwordConfirmationMatches(in.ConfirmPassword, in.Password) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if _, err := mail.ParseAddress(in.Email); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.email_invalid"))
		return
	}
	if reason := NewSetupHandler(h.auth, h.cfg, "").validatePassword(in.Password, i18n.LangFromContext(r.Context())); reason != "" {
		respondError(w, http.StatusBadRequest, reason)
		return
	}
	persistContactEmail := func(value string) error {
		if h.store != nil && h.store.ClusterEnabled() {
			return h.store.SetConfigValue("contact.admin.email", value, "setup")
		}
		return config.SetConfigValues(h.configDir, map[string]any{"contact.admin.email": value})
	}
	previousContactEmail, contactEmailSeeded, seedErr := seedFirstAdminContactEmail(h.cfg, in.Email, persistContactEmail)
	if seedErr != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
		return
	}
	if err := h.auth.CreatePrimaryAdmin(r.Context(), in.Username, in.Password, in.Email); err != nil {
		if contactEmailSeeded {
			if restoreErr := restoreFirstAdminContactEmail(h.cfg, previousContactEmail, persistContactEmail); restoreErr != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
				return
			}
		}
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.primary_admin_create_failed"))
		return
	}
	id, err := h.auth.PrimaryAdminID(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.primary_admin_load_failed"))
		return
	}
	h.mu.Lock()
	state.adminID, state.accountCreated = id, true
	if err := h.persistSetupState(r.Context(), state); err != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.primary_admin_load_failed"))
		return
	}
	h.mu.Unlock()
	respondJSON(w, http.StatusCreated, map[string]any{"created": true})
}

func (h *SetupAPIHandler) Token(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !state.accountCreated {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.account_required"))
		return
	}
	if state.tokenCreated {
		if state.tokenAcknowledged {
			respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.token_already_generated"))
			return
		}
		if state.tokenID > 0 {
			if err := h.tokens.RevokeToken(r.Context(), state.tokenID, "admin", state.adminID); err != nil {
				if !errors.Is(err, service.ErrTokenNotFound) {
					respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.token_create_failed"))
					return
				}
			}
		}
	}
	token, err := h.tokens.CreateToken(r.Context(), state.adminID, "admin", "setup", []string{"global"}, nil)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.token_create_failed"))
		return
	}
	record, err := h.tokens.ValidateToken(r.Context(), token)
	if err != nil || record == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.token_create_failed"))
		return
	}
	state.token, state.tokenCreated, state.tokenID, state.tokenAcknowledged = token, true, record.ID, false
	if err := h.persistSetupState(r.Context(), state); err != nil {
		_ = h.tokens.RevokeToken(r.Context(), record.ID, "admin", state.adminID)
		state.token, state.tokenCreated, state.tokenID = "", false, 0
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.token_create_failed"))
		return
	}
	respondJSON(w, http.StatusCreated, map[string]string{"token": token})
}

func (h *SetupAPIHandler) SaveConfig(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	tokenCreated := state.tokenCreated
	h.mu.Unlock()
	if !tokenCreated {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.token_required"))
		return
	}
	var in struct {
		Name         string `json:"app_name"`
		PublicOrigin string `json:"public_origin"`
		Mode         string `json:"mode"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.invalid_request"))
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.PublicOrigin = strings.TrimSpace(in.PublicOrigin)
	if len(in.Name) > 100 || len(in.PublicOrigin) > 512 || (in.PublicOrigin != "" && !config.IsValidPublicOrigin(in.PublicOrigin)) || (in.Mode != "" && in.Mode != "production" && in.Mode != "development") {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.server_config_invalid"))
		return
	}
	configValues := make(map[string]any, 3)
	if in.Name != "" {
		configValues["branding.title"] = in.Name
	}
	if in.PublicOrigin != "" {
		configValues["server.public_origin"] = in.PublicOrigin
	}
	if in.Mode != "" {
		configValues["server.mode"] = in.Mode
	}
	if len(configValues) > 0 {
		if err := config.SetConfigValues(h.configDir, configValues); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.config_save_failed"))
			return
		}
	}
	if value, ok := configValues["branding.title"].(string); ok {
		h.cfg.Server.Branding.Title = value
	}
	if value, ok := configValues["server.public_origin"].(string); ok {
		h.cfg.Server.PublicOrigin = value
	}
	if value, ok := configValues["server.mode"].(string); ok {
		h.cfg.Server.Mode = value
	}
	h.mu.Lock()
	state.configSaved, state.tokenAcknowledged = true, true
	if err := h.persistSetupState(r.Context(), state); err != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.config_save_failed"))
		return
	}
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, map[string]bool{"saved": true})
}

func (h *SetupAPIHandler) Security(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	configSaved := state.configSaved
	h.mu.Unlock()
	if !configSaved {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.config_required_before_security"))
		return
	}
	var in struct {
		BackupPassword  string          `json:"backup_password"`
		ConfirmPassword json.RawMessage `json:"confirm_password"`
		Enable2FA       bool            `json:"two_factor"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.invalid_request"))
		return
	}
	if in.ConfirmPassword != nil && !passwordConfirmationMatches(in.ConfirmPassword, in.BackupPassword) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if in.Enable2FA {
		admin, err := h.auth.GetAdminByID(r.Context(), state.adminID)
		if err != nil || !admin.TOTPEnabled {
			respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.totp_enrollment_required"))
			return
		}
	}
	if in.BackupPassword != "" {
		key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.backup_password_encrypt_failed"))
			return
		}
		password, err := config.EncryptSecretValue(key, in.BackupPassword)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.backup_password_encrypt_failed"))
			return
		}
		if err := config.SetSecretValue(h.configDir, "backup.encryption.password", password); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.security_save_failed"))
			return
		}
		h.cfg.Server.Backup.Encryption.Enabled = true
		h.cfg.Backup = h.cfg.Server.Backup
	}
	h.mu.Lock()
	state.securitySaved = true
	if err := h.persistSetupState(r.Context(), state); err != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.security_save_failed"))
		return
	}
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, map[string]bool{"saved": true})
}

func (h *SetupAPIHandler) Services(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	securitySaved := state.securitySaved
	h.mu.Unlock()
	if !securitySaved {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.security_required_before_services"))
		return
	}
	var in struct {
		HTTPSEnabled *bool   `json:"https_enabled"`
		LEEnabled    *bool   `json:"letsencrypt_enabled"`
		LEEmail      *string `json:"letsencrypt_email"`
		LEChallenge  *string `json:"letsencrypt_challenge"`
		LEStaging    *bool   `json:"letsencrypt_staging"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.invalid_request"))
		return
	}
	currentSSL := h.cfg.Server.SSL
	updatedSSL := currentSSL
	if in.HTTPSEnabled != nil {
		updatedSSL.Enabled = *in.HTTPSEnabled
		updatedSSL.EnabledMode = strconv.FormatBool(*in.HTTPSEnabled)
	}
	if in.LEEnabled != nil {
		updatedSSL.LetsEncrypt.Enabled = *in.LEEnabled
	}
	if in.LEEmail != nil {
		updatedSSL.LetsEncrypt.Email = strings.TrimSpace(*in.LEEmail)
	}
	if in.LEChallenge != nil {
		updatedSSL.LetsEncrypt.Challenge = strings.TrimSpace(*in.LEChallenge)
	}
	if in.LEStaging != nil {
		updatedSSL.LetsEncrypt.Staging = *in.LEStaging
	}
	configValues := make(map[string]any)
	if in.HTTPSEnabled != nil && updatedSSL.EnabledMode != currentSSL.EnabledMode {
		configValues["ssl.enabled"] = updatedSSL.EnabledMode
	}
	if in.LEEnabled != nil && updatedSSL.LetsEncrypt.Enabled != currentSSL.LetsEncrypt.Enabled {
		configValues["ssl.letsencrypt.enabled"] = updatedSSL.LetsEncrypt.Enabled
	}
	if in.LEEmail != nil && updatedSSL.LetsEncrypt.Email != currentSSL.LetsEncrypt.Email {
		configValues["ssl.letsencrypt.email"] = updatedSSL.LetsEncrypt.Email
	}
	if in.LEChallenge != nil && updatedSSL.LetsEncrypt.Challenge != currentSSL.LetsEncrypt.Challenge {
		configValues["ssl.letsencrypt.challenge"] = updatedSSL.LetsEncrypt.Challenge
	}
	if in.LEStaging != nil && updatedSSL.LetsEncrypt.Staging != currentSSL.LetsEncrypt.Staging {
		configValues["ssl.letsencrypt.staging"] = updatedSSL.LetsEncrypt.Staging
	}
	if len(configValues) > 0 {
		if err := validateAdminSSLConfig(updatedSSL, h.cfg.Server.Mode); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "setup.api.https_certificate_invalid"))
			return
		}
		if h.store != nil && h.store.ClusterEnabled() {
			for key, value := range configValues {
				if err := h.store.SetConfigValue(key, fmt.Sprint(value), "setup"); err != nil {
					respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
					return
				}
			}
			if h.adminHandler == nil || h.adminHandler.regenerateClusterConfig(r.Context()) != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
				return
			}
		} else if err := config.SetConfigValues(h.configDir, configValues); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
			return
		}
		h.cfg.Server.SSL = updatedSSL
	}
	h.mu.Lock()
	state.servicesSaved = true
	if err := h.persistSetupState(r.Context(), state); err != nil {
		h.mu.Unlock()
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.service_settings_save_failed"))
		return
	}
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_required": updatedSSL.EnabledMode != currentSSL.EnabledMode})
}

func (h *SetupAPIHandler) Complete(w http.ResponseWriter, r *http.Request) {
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	if !state.accountCreated || !state.tokenCreated || !state.configSaved || !state.securitySaved || !state.servicesSaved {
		h.mu.Unlock()
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.steps_incomplete"))
		return
	}
	h.mu.Unlock()
	if _, err := config.EnsureSetupToken(h.configDir, false); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.finalize_failed"))
		return
	}
	if h.store != nil {
		if err := h.store.WriteWithTimeout(r.Context(), store.ServerRole, 10*time.Second, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(r.Context(), `DELETE FROM setup_progress WHERE id='server'`)
			return err
		}); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.finalize_failed"))
			return
		}
	}
	h.mu.Lock()
	h.state = nil
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, map[string]any{"complete": true, "login_path": config.PathWithBaseURL(r, h.cfg.Server.BaseURL, "/server/auth/login")})
}

// TOTPSetup starts TOTP enrollment after the setup Bearer token is validated.
func (h *SetupAPIHandler) TOTPSetup(w http.ResponseWriter, r *http.Request) {
	h.withSetupTOTP(w, r, "totp/setup")
}

// TOTPVerify verifies a setup-scoped TOTP enrollment and returns recovery keys.
func (h *SetupAPIHandler) TOTPVerify(w http.ResponseWriter, r *http.Request) {
	h.withSetupTOTP(w, r, "totp/verify")
}

// TOTPRecoveryKeysAck activates the setup TOTP credential after key acknowledgement.
func (h *SetupAPIHandler) TOTPRecoveryKeysAck(w http.ResponseWriter, r *http.Request) {
	h.withSetupTOTP(w, r, "recovery-keys/ack")
}

func (h *SetupAPIHandler) withSetupTOTP(w http.ResponseWriter, r *http.Request, endpoint string) {
	if h.adminHandler == nil || h.auth == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "setup.api.totp_unavailable"))
		return
	}
	state, ok := h.session(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	adminID := state.adminID
	validToken := state.tokenCreated
	h.mu.Unlock()
	if !validToken {
		respondError(w, http.StatusConflict, i18n.Tr(r, "setup.api.token_required"))
		return
	}
	admin, err := h.auth.GetAdminByID(r.Context(), adminID)
	if err != nil || admin == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.admin_not_found"))
		return
	}
	apiBase := "/api/v1"
	adminPath := "admin"
	if h.cfg != nil {
		apiBase = h.cfg.Server.APIBasePath()
		if configured := strings.Trim(h.cfg.Server.AdminPath, "/"); configured != "" {
			adminPath = configured
		}
	}
	path := apiBase + "/server/" + adminPath + "/" + url.PathEscape(admin.Username) + "/profile/security/" + endpoint
	request := r.Clone(context.WithValue(r.Context(), setupTOTPContextKey{}, true))
	request.URL = &url.URL{Path: path}
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	requestContext := context.WithValue(request.Context(), BearerContextKey, &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("admin_username", admin.Username)
	requestContext = context.WithValue(requestContext, chi.RouteCtxKey, routeContext)
	request = request.WithContext(requestContext)
	var target http.HandlerFunc
	switch endpoint {
	case "totp/setup":
		target = h.adminHandler.AdminTOTPSetup
	case "totp/verify":
		target = h.adminHandler.AdminTOTPVerify
	case "recovery-keys/ack":
		target = h.adminHandler.AdminAcknowledgeRecoveryKeys
	default:
		respondError(w, http.StatusNotFound, i18n.Tr(r, "setup.api.totp_route_not_found"))
		return
	}
	target(w, request)
}

func (h *SetupAPIHandler) session(w http.ResponseWriter, r *http.Request) (*setupAPIState, bool) {
	if _, pending, err := h.recoveryMarker(r.Context()); err != nil || pending {
		respondErrorCode(w, http.StatusConflict, "SETUP_STEP_ORDER", i18n.Tr(r, "setup.api.session_required"))
		return nil, false
	}
	token := setupBearerToken(r)
	if token == "" || !h.setupTokenValid(r.Context(), token) {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.session_required"))
		return nil, false
	}
	h.mu.Lock()
	state := h.state
	h.mu.Unlock()
	if state == nil {
		var err error
		state, err = h.loadSetupState(r.Context())
		if err == nil && state != nil {
			h.mu.Lock()
			if h.state == nil {
				h.state = state
			} else {
				state = h.state
			}
			h.mu.Unlock()
		}
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "setup.api.session_required"))
			return nil, false
		}
	}
	if state == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "setup.api.session_required"))
		return nil, false
	}
	return state, true
}

func setupBearerToken(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(value) < 8 || !strings.EqualFold(value[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(value[7:])
}
