package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

func addPendingActivationUser(t *testing.T, st *store.Store, username, token string, expiresAt time.Time) {
	t.Helper()
	result, err := st.UsersDB.ExecContext(t.Context(),
		`INSERT INTO users (username, email, password_hash, account_status) VALUES (?, ?, '', 'pending_activation')`, username, username+"@example.test")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	if _, err := st.UsersDB.ExecContext(t.Context(),
		`INSERT INTO user_activations (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
		hex.EncodeToString(digest[:]), userID, expiresAt.Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestUserActivationBrowserAndAPIFlows(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)
	const token = "activation-browser-token"
	addPendingActivationUser(t, st, "activation-browser", token, time.Now().Add(time.Hour))
	get := withChiParam(httptest.NewRequest(http.MethodGet, "/server/auth/activate/"+token, nil), "token", token)
	page := httptest.NewRecorder()
	h.UserActivationPage(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="password"`) || !strings.Contains(page.Body.String(), `name="confirm_password"`) || !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatalf("activation page status=%d body=%s", page.Code, page.Body.String())
	}
	if page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("activation page headers=%v", page.Header())
	}
	apiGet := httptest.NewRecorder()
	h.APIValidateUserActivation(apiGet, apiRecorderRequest(http.MethodGet, "/api/v1/server/auth/activate/"+token, "token", token, ""))
	if apiGet.Code != http.StatusOK || !strings.Contains(apiGet.Body.String(), `"valid": true`) {
		t.Fatalf("API validation status=%d body=%s", apiGet.Code, apiGet.Body.String())
	}
	apiMismatch := httptest.NewRecorder()
	h.APIActivateUser(apiMismatch, apiRecorderRequest(http.MethodPost, "/api/v1/server/auth/activate/"+token, "token", token, `{"password":"correct-horse-battery","confirm_password":"different-password"}`))
	if apiMismatch.Code != http.StatusUnprocessableEntity {
		t.Fatalf("optional API password confirmation mismatch status=%d body=%s", apiMismatch.Code, apiMismatch.Body.String())
	}
	apiNullConfirmation := httptest.NewRecorder()
	h.APIActivateUser(apiNullConfirmation, apiRecorderRequest(http.MethodPost, "/api/v1/server/auth/activate/"+token, "token", token, `{"password":"correct-horse-battery","confirm_password":null}`))
	if apiNullConfirmation.Code != http.StatusUnprocessableEntity {
		t.Fatalf("explicit null API password confirmation status=%d body=%s", apiNullConfirmation.Code, apiNullConfirmation.Body.String())
	}
	if err := h.authService.ValidateUserActivationToken(t.Context(), token); err != nil {
		t.Fatalf("mismatched API confirmation consumed activation token: %v", err)
	}
	apiPost := httptest.NewRecorder()
	h.APIActivateUser(apiPost, apiRecorderRequest(http.MethodPost, "/api/v1/server/auth/activate/"+token, "token", token, `{"password":"correct-horse-battery"}`))
	if apiPost.Code != http.StatusOK {
		t.Fatalf("API activation status=%d body=%s", apiPost.Code, apiPost.Body.String())
	}
	if err := h.authService.ValidateUserActivationToken(t.Context(), token); err == nil {
		t.Fatal("API activation left token usable")
	}
}

func TestUserActivationWebFormSetsPasswordAndConsumesToken(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	const token = "activation-web-token"
	addPendingActivationUser(t, st, "activation-web", token, time.Now().Add(time.Hour))
	mismatch := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/activate/"+token, strings.NewReader("password=correct-horse-battery&confirm_password=different")), "token", token)
	mismatch.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchResponse := httptest.NewRecorder()
	h.CompleteUserActivationWeb(mismatchResponse, mismatch)
	if mismatchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched password confirmation status=%d body=%s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	if err := auth.ValidateUserActivationToken(t.Context(), token); err != nil {
		t.Fatalf("mismatched password confirmation consumed activation token: %v", err)
	}
	form := "password=correct-horse-battery&confirm_password=correct-horse-battery"
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/activate/"+token, strings.NewReader(form)), "token", token)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.CompleteUserActivationWeb(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("web activation status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	user, err := auth.GetUserByUsername(t.Context(), "activation-web")
	if err != nil || user == nil {
		t.Fatalf("activated user=%+v err=%v", user, err)
	}
	if err := auth.ValidateUserActivationToken(t.Context(), token); err == nil {
		t.Fatal("web activation left token usable")
	}
	if err := auth.VerifyPassword(user.ID, "correct-horse-battery"); err != nil {
		t.Fatal("web activation did not set the password")
	}
}

func TestUserActivationInvalidTokensShareGenericAPIError(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)
	for _, token := range []string{"missing-activation-token"} {
		response := httptest.NewRecorder()
		h.APIValidateUserActivation(response, apiRecorderRequest(http.MethodGet, "/api/v1/server/auth/activate/"+token, "token", token, ""))
		if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "INVALID_ACTIVATION") {
			t.Errorf("invalid API activation status=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func apiRecorderRequest(method, target, param, value, body string) *http.Request {
	request := withChiParam(httptest.NewRequest(method, target, strings.NewReader(body)), param, value)
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}
