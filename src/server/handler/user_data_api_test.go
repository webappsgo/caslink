package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func requestWithFingerprint(r *http.Request, fingerprint string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), CredentialFingerprintContextKey, fingerprint))
}

func TestWriteReauthenticationErrorUsesRequestLanguage(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", nil)
	request.Header.Set("Accept-Language", "fr")
	i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeReauthenticationError(w, r)
	})).ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	if !strings.Contains(response.Body.String(), i18n.T("fr", "errors.2fa_required")) {
		t.Fatalf("response does not contain the French message: %s", response.Body.String())
	}
}

func TestAPIReauthenticateIssuesCredentialBoundProof(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetUserDataServices(service.NewUserDataService(st), nil, nil)
	user := seedUser(t, auth, "reauth-user", "reauth-user@example.test")
	fingerprint := strings.Repeat("a", 64)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":"correct-horse-battery-staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request = requestWithFingerprint(withUser(request, user), fingerprint)
	response := httptest.NewRecorder()
	h.APIReauthenticate(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reauth status = %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["verified"] != true || body["expires_at"] == nil {
		t.Fatalf("reauth response = %+v", body)
	}
	data := h.userDataService
	if err := data.ConsumeReauthenticationProof(request.Context(), user.ID, strings.Repeat("b", 64)); err == nil {
		t.Fatal("proof transferred to another credential")
	}
	if err := data.ConsumeReauthenticationProof(request.Context(), user.ID, fingerprint); err != nil {
		t.Fatal(err)
	}
}

func TestAPIReauthenticateEnforcesPasskeyChallengeHandle(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "passkey requires challenge id", body: `{"password":"correct-horse-battery-staple","second_factor":{"type":"passkey","proof":{}}}`},
		{name: "other factors forbid challenge id", body: `{"password":"correct-horse-battery-staple","second_factor":{"type":"totp","proof":"123456","challenge_id":"opaque"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, auth, _, _, st := newUserTestHandler(t)
			h.SetUserDataServices(service.NewUserDataService(st), nil, nil)
			user := seedUser(t, auth, "reauth-handle", "reauth-handle@example.test")
			request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request = requestWithFingerprint(withUser(request, user), strings.Repeat("d", 64))
			response := httptest.NewRecorder()
			h.APIReauthenticate(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("reauth status = %d, want 401: %s", response.Code, response.Body.String())
			}
			var body APIResponse
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Error != "REAUTHENTICATION_REQUIRED" {
				t.Fatalf("error code = %q, want REAUTHENTICATION_REQUIRED", body.Error)
			}
		})
	}
}

func TestAPIRequestDataExportConsumesFreshProofAndQueuesRequest(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetUserDataServices(service.NewUserDataService(st), nil, nil)
	user := seedUser(t, auth, "export-user", "export-user@example.test")
	fingerprint := strings.Repeat("c", 64)
	if _, err := h.userDataService.IssueReauthenticationProof(context.Background(), user.ID, fingerprint); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/export", nil)
	request = requestWithFingerprint(withUser(request, user), fingerprint)
	response := httptest.NewRecorder()
	h.APIRequestDataExport(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("export request status = %d: %s", response.Code, response.Body.String())
	}
	data := decodeAPIResponse(t, response).Data.(map[string]any)
	if data["request_id"] == "" || data["status"] != "queued" || data["status_url"] == "" {
		t.Fatalf("export request response = %+v", data)
	}
	if err := h.userDataService.ConsumeReauthenticationProof(context.Background(), user.ID, fingerprint); err == nil {
		t.Fatal("export request did not consume its reauthentication proof")
	}
}

func TestAPIRequestDataDeletionRequiresOrganizationOwnershipTransfer(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "deletion-org-owner", "deletion-org-owner@example.test")
	if _, err := service.NewOrgService(st).CreateOrganization(context.Background(), user.ID, "Owned Org", "owned-org"); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("e", 64)
	if _, err := data.IssueReauthenticationProof(context.Background(), user.ID, fingerprint); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete", strings.NewReader(`{"confirm":true}`))
	request.Header.Set("Content-Type", "application/json")
	request = requestWithFingerprint(withUser(request, user), fingerprint)
	response := httptest.NewRecorder()
	h.APIRequestDataDeletion(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("deletion request status = %d, want 409: %s", response.Code, response.Body.String())
	}
	var body APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error != "ORG_OWNERSHIP_TRANSFER_REQUIRED" {
		t.Fatalf("deletion error code = %q", body.Error)
	}
	if err := data.ConsumeReauthenticationProof(context.Background(), user.ID, fingerprint); err != nil {
		t.Fatalf("ownership guard consumed the reauthentication proof: %v", err)
	}
	var requests int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM privacy_requests WHERE user_id=? AND kind='delete'`, user.ID).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatalf("queued deletion requests = %d, want 0", requests)
	}
}

func TestAPIRequestDataDeletionReturnsStatusCapabilityOnlyOnce(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "deletion-status-user", "deletion-status@example.test")
	fingerprint := strings.Repeat("f", 64)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := data.IssueReauthenticationProof(context.Background(), user.ID, fingerprint); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete", strings.NewReader(`{"confirm":true}`))
		request.Header.Set("Content-Type", "application/json")
		request = requestWithFingerprint(withUser(request, user), fingerprint)
		response := httptest.NewRecorder()
		h.APIRequestDataDeletion(response, request)
		if response.Code != http.StatusAccepted {
			t.Fatalf("deletion request status = %d: %s", response.Code, response.Body.String())
		}
		body := decodeAPIResponse(t, response).Data.(map[string]any)
		if body["status"] != "queued" {
			t.Fatalf("deletion request response = %+v", body)
		}
		if attempt == 0 {
			capability, ok := body["status_capability"].(string)
			if !ok || len(capability) != 43 {
				t.Fatalf("initial status capability = %#v", body["status_capability"])
			}
		} else if _, exists := body["status_capability"]; exists {
			t.Fatalf("reused request disclosed status capability again: %+v", body)
		}
	}
}

func TestAPIRequestDataDeletionRevokesCurrentBrowserSession(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "api-deletion-session", "api-deletion-session@example.test")
	sessionID, err := auth.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("j", 64)
	if _, err := data.IssueReauthenticationProof(context.Background(), user.ID, fingerprint); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete", strings.NewReader(`{"confirm":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	request = requestWithFingerprint(withUser(request, user), fingerprint)
	response := httptest.NewRecorder()
	h.APIRequestDataDeletion(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("deletion response = %d: %s", response.Code, response.Body.String())
	}
	if _, err := auth.ValidateUserSession(context.Background(), sessionID); err == nil {
		t.Fatal("deletion request left the current browser session active")
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("deletion response did not expire the user session cookie")
}

func TestAPIReauthenticateUsesStableChallengeForInvalidPassword(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetUserDataServices(service.NewUserDataService(st), nil, nil)
	user := seedUser(t, auth, "reauth-invalid", "reauth-invalid@example.test")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":"wrong-password"}`))
	response := httptest.NewRecorder()
	h.APIReauthenticate(response, withUser(request, user))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid password status = %d, want 401", response.Code)
	}
	var body APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error != "REAUTHENTICATION_REQUIRED" {
		t.Fatalf("error code = %q", body.Error)
	}
}

func TestAPIDownloadUserDataExportRequiresReadyOwnerAndReturnsPlainJSON(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	keyText, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := appcrypto.DecodeKey(keyText)
	if err != nil {
		t.Fatal(err)
	}
	data.ConfigureExportStorage(filepath.Join(t.TempDir(), "privacy", "exports"), key)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "download-owner", "download-owner@example.test")
	requestRecord, _, err := data.CreateRequest(t.Context(), user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.ClaimNextExport(t.Context()); err != nil {
		t.Fatal(err)
	}
	payload := `{"format":1,"profile":{}}`
	if err := data.CompleteExport(t.Context(), requestRecord.ID, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+requestRecord.ID, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("export_id", requestRecord.ID)
	request = withUser(request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext)), user)
	response := httptest.NewRecorder()
	h.APIDownloadUserDataExport(response, request)
	if response.Code != http.StatusOK || response.Body.String() != payload {
		t.Fatalf("download status=%d body=%q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
	}
}
