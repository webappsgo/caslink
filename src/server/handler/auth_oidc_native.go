package handler

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

const maxPendingNativeOIDCLogins = 2048

var (
	errNativeOIDCLoginLimit   = errors.New("too many pending native OIDC logins")
	errNativeOIDCLoginMissing = errors.New("native OIDC login is missing or already completed")
)

type oidcNativeLogin struct {
	Provider     string
	Transaction  extauth.OIDCTransaction
	PreAuth      *oidcPreAuthState
	Expires      time.Time
	CallbackUsed bool
	Completed    bool
	Code         string
	Response     map[string]any
}

func (h *OIDCHandler) storeNativeLDAPOnboarding(provider string, principal oidcPreAuthState) (string, error) {
	requestID, err := newOIDCOpaqueValue()
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneNativeOIDCLoginsLocked(now)
	if len(h.nativeLogins) >= maxPendingNativeOIDCLogins {
		return "", errNativeOIDCLoginLimit
	}
	principal.RequestID = requestID
	principal.Expires = now.Add(oidcTransactionTTL).Unix()
	h.nativeLogins[requestID] = &oidcNativeLogin{
		Provider: provider, PreAuth: &principal, Expires: now.Add(oidcTransactionTTL), CallbackUsed: true,
	}
	return requestID, nil
}

func (h *OIDCHandler) nativeLDAPPreAuth(requestID, provider string) (oidcPreAuthState, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneNativeOIDCLoginsLocked(time.Now())
	login := h.nativeLogins[requestID]
	if login == nil || login.PreAuth == nil || (provider != "" && !strings.EqualFold(login.Provider, provider)) {
		return oidcPreAuthState{}, false
	}
	return *login.PreAuth, true
}

func newOIDCOpaqueValue() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (h *OIDCHandler) pruneNativeOIDCLoginsLocked(now time.Time) {
	for requestID, login := range h.nativeLogins {
		if login == nil || !login.Expires.After(now) {
			if login != nil {
				delete(h.nativeStates, login.Transaction.State)
			}
			delete(h.nativeLogins, requestID)
		}
	}
}

func (h *OIDCHandler) storeNativeOIDCTransaction(provider string, transaction extauth.OIDCTransaction) (string, error) {
	requestID, err := newOIDCOpaqueValue()
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneNativeOIDCLoginsLocked(now)
	if len(h.nativeLogins) >= maxPendingNativeOIDCLogins {
		return "", errNativeOIDCLoginLimit
	}
	login := &oidcNativeLogin{Provider: provider, Transaction: transaction, Expires: now.Add(oidcTransactionTTL)}
	h.nativeLogins[requestID] = login
	h.nativeStates[transaction.State] = requestID
	return requestID, nil
}

func (h *OIDCHandler) claimNativeOIDCTransaction(provider, state string) (string, oidcTransactionState, bool) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneNativeOIDCLoginsLocked(now)
	requestID := h.nativeStates[state]
	login := h.nativeLogins[requestID]
	if login == nil {
		return "", oidcTransactionState{}, false
	}
	if !strings.EqualFold(login.Provider, provider) || login.CallbackUsed || subtle.ConstantTimeCompare([]byte(login.Transaction.State), []byte(state)) != 1 {
		h.deleteNativeOIDCLoginLocked(requestID)
		return "", oidcTransactionState{}, false
	}
	login.CallbackUsed = true
	return requestID, oidcTransactionState{
		Provider: provider,
		State:    login.Transaction.State,
		Nonce:    login.Transaction.Nonce,
		Verifier: login.Transaction.CodeVerifier,
		Expires:  login.Expires.Unix(),
	}, true
}

func (h *OIDCHandler) completeNativeOIDCLogin(requestID string, response map[string]any) error {
	if requestID == "" {
		return errNativeOIDCLoginMissing
	}
	code, err := newOIDCOpaqueValue()
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneNativeOIDCLoginsLocked(time.Now())
	login := h.nativeLogins[requestID]
	if login == nil || !login.CallbackUsed || login.Completed {
		return errNativeOIDCLoginMissing
	}
	login.Code = code
	login.Response = response
	login.Completed = true
	return nil
}

func (h *OIDCHandler) deleteNativeOIDCLoginLocked(requestID string) {
	login := h.nativeLogins[requestID]
	if login == nil {
		return
	}
	delete(h.nativeStates, login.Transaction.State)
	delete(h.nativeLogins, requestID)
}

func (h *OIDCHandler) discardNativeOIDCTransaction(requestID string) {
	if requestID == "" {
		return
	}
	h.mu.Lock()
	h.deleteNativeOIDCLoginLocked(requestID)
	h.mu.Unlock()
}

func (h *OIDCHandler) exchangeNativeOIDCLogin(w http.ResponseWriter, r *http.Request, provider string) {
	var request struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || strings.TrimSpace(request.RequestID) == "" {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	now := time.Now()
	h.mu.Lock()
	login := h.nativeLogins[request.RequestID]
	if login == nil {
		h.pruneNativeOIDCLoginsLocked(now)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !strings.EqualFold(login.Provider, provider) {
		h.deleteNativeOIDCLoginLocked(request.RequestID)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !login.Expires.After(now) {
		h.deleteNativeOIDCLoginLocked(request.RequestID)
		h.pruneNativeOIDCLoginsLocked(now)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !login.Completed {
		h.pruneNativeOIDCLoginsLocked(now)
		h.mu.Unlock()
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	if request.Code != "" && subtle.ConstantTimeCompare([]byte(login.Code), []byte(request.Code)) != 1 {
		h.deleteNativeOIDCLoginLocked(request.RequestID)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	response := login.Response
	h.deleteNativeOIDCLoginLocked(request.RequestID)
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, response)
}

func (h *OIDCHandler) renderNativeOIDCLoginComplete(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	title := i18n.T(lang, "auth.native_login_complete_title")
	h.renderer.Render(w, "template/auth/external_login_complete.tmpl", struct{ tmpl.Data }{
		Data: newPageData(h.config, r, title, nil),
	})
}

func (h *OIDCHandler) externalLoginRequiresMFA(r *http.Request, userType string, userID int64) (bool, error) {
	var enabled bool
	switch userType {
	case "admin":
		admin, err := h.authService.GetAdminByID(r.Context(), userID)
		if err != nil {
			return false, err
		}
		enabled = admin.TOTPEnabled
	case "user":
		user, err := h.authService.GetUserByID(r.Context(), userID)
		if err != nil {
			return false, err
		}
		enabled = user.TOTPEnabled
	default:
		return false, errors.New("unsupported external account type")
	}
	hasPasskey, err := h.authService.HasPasskeyCredentials(r.Context(), userType, userID)
	if err != nil {
		return false, err
	}
	return enabled || hasPasskey, nil
}

func (h *OIDCHandler) createExternalLoginCredential(r *http.Request, userType string, userID int64, requestID string) (string, bool, error) {
	if requestID != "" {
		if h.tokenService == nil {
			return "", false, errors.New("API token service is unavailable")
		}
		if _, err := h.authService.PasswordChangeRequired(r.Context(), userType, userID); err != nil {
			return "", false, fmt.Errorf("check external login password lifecycle: %w", err)
		}
		expires := time.Now().UTC().Add(24 * time.Hour)
		token, err := h.tokenService.CreateToken(r.Context(), userID, userType, "login", []string{"global"}, &expires)
		return token, false, err
	}
	if userType == "admin" {
		session, err := h.authService.CreateSessionWithMetadata(r.Context(), userID, realClientIP(r), r.UserAgent())
		return session, false, err
	}
	if userType != "user" {
		return "", false, errors.New("unsupported external account type")
	}
	session, isNewLogin, err := h.authService.CreateUserSessionWithMetadata(r.Context(), userID, false, realClientIP(r), r.UserAgent())
	return session, isNewLogin, err
}
