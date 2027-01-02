package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserInvitePageLocksUsernameAndCompletesWithoutJavaScript(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.Mode = "private"
	invites := service.NewInviteService(st)
	code, _, err := invites.CreateInvite(t.Context(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration, Username: "fixed-name",
	})
	if err != nil {
		t.Fatal(err)
	}
	get := withChiParam(httptest.NewRequest(http.MethodGet, "/server/auth/invite/user/"+code, nil), "token", code)
	page := httptest.NewRecorder()
	h.UserInvitePage(page, get)
	if page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invite page headers = %#v", page.Header())
	}
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `value="fixed-name" readonly`) {
		t.Fatalf("invite page = %d %s", page.Code, page.Body.String())
	}
	if !strings.Contains(page.Body.String(), `name="confirm_password"`) {
		t.Fatal("invite page omitted the required password confirmation control")
	}
	mismatchForm := url.Values{"email": {"fixed@example.test"}, "password": {"correct-horse-battery"}, "confirm_password": {"different-password"}}
	mismatchRequest := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/invite/user/"+code, strings.NewReader(mismatchForm.Encode())), "token", code)
	mismatchRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchResponse := httptest.NewRecorder()
	h.CompleteUserInviteWeb(mismatchResponse, mismatchRequest)
	if mismatchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched invite password confirmation status=%d body=%s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindUserRegistration); err != nil {
		t.Fatalf("mismatched password confirmation consumed invite: %v", err)
	}
	form := url.Values{"email": {"fixed@example.test"}, "password": {"correct-horse-battery"}, "confirm_password": {"correct-horse-battery"}}
	post := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/invite/user/"+code, strings.NewReader(form.Encode())), "token", code)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.CompleteUserInviteWeb(response, post)
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invite completion headers = %#v", response.Header())
	}
	if response.Code != http.StatusSeeOther {
		t.Fatalf("complete status = %d %s", response.Code, response.Body.String())
	}
	user, err := auth.GetUserByUsername(t.Context(), "fixed-name")
	if err != nil || user.Email != "fixed@example.test" {
		t.Fatalf("created user = %+v, err %v", user, err)
	}
}

func TestAPIUserInviteValidationAndCompletion(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)
	invites := service.NewInviteService(st)
	code, _, err := invites.CreateInvite(t.Context(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration, Username: "api-fixed",
	})
	if err != nil {
		t.Fatal(err)
	}
	get := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/user/"+code, nil), "token", code)
	validation := httptest.NewRecorder()
	h.APIValidateUserInvite(validation, get)
	compact := compactJSONForTest(t, validation.Body.String())
	if validation.Code != http.StatusOK || !strings.Contains(compact, `"valid":true`) || !strings.Contains(compact, `"username":"api-fixed"`) || !strings.Contains(compact, `"expires_at":`) {
		t.Fatalf("validation = %d %s", validation.Code, validation.Body.String())
	}
	invalidBody := `{"email":"api-fixed@example.test","password":"correct-horse-battery","confirm_password":"different-password"}`
	invalidPost := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/user/"+code, strings.NewReader(invalidBody)), "token", code)
	invalidPost.Header.Set("Content-Type", "application/json")
	strictResponse := httptest.NewRecorder()
	h.APICompleteUserInvite(strictResponse, invalidPost)
	if strictResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched optional API invite confirmation status=%d body=%s", strictResponse.Code, strictResponse.Body.String())
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindUserRegistration); err != nil {
		t.Fatalf("invalid API body consumed invite: %v", err)
	}
	body := `{"email":"api-fixed@example.test","password":"correct-horse-battery"}`
	post := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/user/"+code, strings.NewReader(body)), "token", code)
	post.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICompleteUserInvite(response, post)
	if response.Code != http.StatusCreated {
		t.Fatalf("completion = %d %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Username string `json:"username"`
			Status   string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Username != "api-fixed" || envelope.Data.Status != "active" {
		t.Fatalf("completion response = %+v", envelope)
	}
	invalid := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/user/invalid?lang=fr", nil), "token", "invalid")
	invalidResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIValidateUserInvite)).ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusNotFound || invalidResponse.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("invalid invite validation = %d %s, want generic JSON 404", invalidResponse.Code, invalidResponse.Body.String())
	}
	if !strings.Contains(invalidResponse.Body.String(), i18n.T("fr", "auth.registration_failed")) {
		t.Fatalf("invalid invite error is not localized: %s", invalidResponse.Body.String())
	}
	consumed := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/user/"+code+"?lang=fr", nil), "token", code)
	consumedResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIValidateUserInvite)).ServeHTTP(consumedResponse, consumed)
	if consumedResponse.Code != invalidResponse.Code || consumedResponse.Body.String() != invalidResponse.Body.String() {
		t.Fatalf("consumed invite response = %d %s, invalid response = %d %s", consumedResponse.Code, consumedResponse.Body.String(), invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestAPIAdminInviteValidationDoesNotConsumeOrRevealInvite(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)
	invites := service.NewInviteService(st)
	code, invite, err := invites.CreateInvite(t.Context(), service.CreateInviteParams{
		Kind: service.InviteKindAdminRegistration,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/one-time", nil), "token", code)
	response := httptest.NewRecorder()
	h.APIValidateAdminInvite(response, request)
	compact := compactJSONForTest(t, response.Body.String())
	if response.Code != http.StatusOK || !strings.Contains(compact, `"valid":true`) || !strings.Contains(compact, `"expires_at":`) || strings.Contains(response.Body.String(), code) {
		t.Fatalf("admin invite validation response = %d (body omitted)", response.Code)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("validation cache policy = %q", response.Header().Get("Cache-Control"))
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindAdminRegistration); err != nil {
		t.Fatalf("validation consumed the invite: %v", err)
	}
	if err := invites.RevokeInvite(t.Context(), invite.ID); err != nil {
		t.Fatal(err)
	}
	invalid := httptest.NewRecorder()
	h.APIValidateAdminInvite(invalid, withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/invalid", nil), "token", "invalid"))
	revoked := httptest.NewRecorder()
	h.APIValidateAdminInvite(revoked, withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/revoked", nil), "token", code))
	if invalid.Code != http.StatusNotFound || revoked.Code != invalid.Code || revoked.Body.String() != invalid.Body.String() {
		t.Fatalf("invalid/revoked invite response mismatch: invalid=%d revoked=%d", invalid.Code, revoked.Code)
	}
}

func TestAdminInviteWebAcceptanceCollectsEmailAndConsumesInvite(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	invites := service.NewInviteService(st)
	code, _, err := invites.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration})
	if err != nil {
		t.Fatal(err)
	}
	get := withChiParam(httptest.NewRequest(http.MethodGet, "/server/auth/invite/server/one-time", nil), "token", code)
	page := httptest.NewRecorder()
	h.AdminInvitePage(page, get)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invite page = %d, headers %#v", page.Code, page.Header())
	}
	for _, field := range []string{`name="username"`, `name="email"`, `name="password"`, `name="confirm_password"`} {
		if !strings.Contains(page.Body.String(), field) {
			t.Errorf("invite page missing field %s", field)
		}
	}
	mismatchForm := url.Values{"username": {"newadmin"}, "email": {"newadmin@example.test"}, "password": {"StrongPass123!"}, "confirm_password": {"different-password"}}
	mismatchPost := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/invite/server/one-time", strings.NewReader(mismatchForm.Encode())), "token", code)
	mismatchPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchResponse := httptest.NewRecorder()
	h.AdminInvitePage(mismatchResponse, mismatchPost)
	if mismatchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched admin invite password confirmation = %d %s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindAdminRegistration); err != nil {
		t.Fatalf("mismatched password confirmation consumed admin invite: %v", err)
	}
	form := url.Values{"username": {"newadmin"}, "email": {"newadmin@example.test"}, "password": {"StrongPass123!"}, "confirm_password": {"StrongPass123!"}}
	post := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/invite/server/one-time", strings.NewReader(form.Encode())), "token", code)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.AdminInvitePage(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("invite completion = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	admin, err := auth.AuthenticateAdmin(t.Context(), "newadmin", "StrongPass123!")
	if err != nil || admin.Email != "newadmin@example.test" {
		t.Fatalf("created admin = %+v, err %v", admin, err)
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindAdminRegistration); !errors.Is(err, service.ErrInviteUsed) {
		t.Fatalf("invite after completion = %v, want consumed", err)
	}
}

func TestAPICompleteAdminInviteReturnsMaskedIdentityWithoutCredential(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "inviter", "InviterPass123!", "inviter@caslink.test"); err != nil {
		t.Fatal(err)
	}
	invites := service.NewInviteService(st)
	code, _, err := invites.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration, CreatedBy: 1})
	if err != nil {
		t.Fatal(err)
	}
	mismatch := `{"username":"newadmin","email":"newadmin@example.test","password":"StrongPass123!","confirm_password":"different-password"}`
	mismatchRequest := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/server/one-time", strings.NewReader(mismatch)), "token", code)
	mismatchRequest.Header.Set("Content-Type", "application/json")
	mismatchResponse := httptest.NewRecorder()
	h.APICompleteAdminInvite(mismatchResponse, mismatchRequest)
	if mismatchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched optional admin invite confirmation status=%d body=%s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	if _, err := invites.ValidateInvite(t.Context(), code, service.InviteKindAdminRegistration); err != nil {
		t.Fatalf("mismatched confirmation consumed admin invite: %v", err)
	}
	body := `{"username":"newadmin","email":"newadmin@example.test","password":"StrongPass123!"}`
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/server/one-time", strings.NewReader(body)), "token", code)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICompleteAdminInvite(response, request)
	compact := compactJSONForTest(t, response.Body.String())
	if response.Code != http.StatusCreated || !strings.Contains(compact, `"username":"newadmin"`) || !strings.Contains(compact, `"email":"n***@example.test"`) || !strings.Contains(compact, `"status":"active"`) {
		t.Fatalf("admin invite response = %d %s", response.Code, compact)
	}
	if strings.Contains(response.Body.String(), code) || strings.Contains(response.Body.String(), "StrongPass123!") || strings.Contains(response.Body.String(), "newadmin@example.test") || strings.Contains(compact, `"token"`) {
		t.Fatal("admin invite response exposed a credential or unmasked email")
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "admin.created")
	if actorType != "admin" || actorID != "1" || !strings.Contains(details, "admin_username=newadmin") || !strings.Contains(details, "created_by=inviter") {
		t.Fatalf("admin creation audit = actor %s/%s details %q", actorType, actorID, details)
	}
}
