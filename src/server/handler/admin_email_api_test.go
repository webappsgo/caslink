package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIAdminEmailSettingsRedactsPasswordAndUpdatesPartialFields(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Notifications.Email.SMTP.Password = "smtp-secret"
	if err := config.SetSecretValue(h.configDir, "notify.email.smtp.password", "smtp-secret"); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	h.APIAdminEmailSettings(get, httptest.NewRequest(http.MethodGet, "/email", nil))
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "smtp-secret") || !strings.Contains(get.Body.String(), `"password_configured": true`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}
	patch := httptest.NewRecorder()
	h.APIAdminEmailSettings(patch, httptest.NewRequest(http.MethodPatch, "/email", strings.NewReader(`{"smtp":{"host":"smtp.example.test","user":"mailer","tls":{"mode":"starttls"}},"from":{"name":"Example","address":"mailer@example.test"}}`)))
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"host": "smtp.example.test"`) || strings.Contains(patch.Body.String(), "smtp-secret") {
		t.Fatalf("PATCH status=%d body=%s", patch.Code, patch.Body.String())
	}
	if h.cfg.Server.Notifications.Email.SMTP.Host != "smtp.example.test" || h.cfg.Server.Notifications.Email.SMTP.Username != "mailer" || h.cfg.Server.Notifications.Email.SMTP.TLS != "starttls" || h.cfg.Server.Notifications.Email.From.Email != "mailer@example.test" || h.cfg.Server.Notifications.Email.SMTP.Password != "smtp-secret" {
		t.Fatal("partial update did not preserve existing secret or apply host")
	}
}

func TestAPIAdminEmailSettingsRejectsInvalidPatchWithoutApplyingFields(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Notifications.Email.SMTP.Host = "smtp.before.test"
	for _, body := range []string{
		`{"smtp":{"host":"smtp.after.test","port":70000}}`,
		`{"smtp":{"username":"u","unexpected":"x"}}`,
		`{"from":{"email":"not-an-email"}}`,
		`{"smtp":{"port":"587"}}`,
	} {
		response := httptest.NewRecorder()
		h.APIAdminEmailSettings(response, httptest.NewRequest(http.MethodPatch, "/email", strings.NewReader(body)))
		if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"details": null`) {
			t.Errorf("body=%s status=%d response=%s", body, response.Code, response.Body.String())
		}
		if h.cfg.Server.Notifications.Email.SMTP.Host != "smtp.before.test" {
			t.Fatalf("invalid patch changed host: %q", h.cfg.Server.Notifications.Email.SMTP.Host)
		}
	}
}

func TestAPIAdminEmailTestValidatesBearerAndRecipient(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	seedAdminSession(t, h, authService)
	var adminID int64
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM admins LIMIT 1`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	request := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/test", strings.NewReader(`{"recipient":"bad address"}`)), &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	response := httptest.NewRecorder()
	h.APIAdminEmailTest(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "RECIPIENT_REQUIRED") {
		t.Fatalf("invalid recipient response=%d %s", response.Code, response.Body.String())
	}
	request = withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/test", strings.NewReader(`{"unexpected":true}`)), &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	response = httptest.NewRecorder()
	h.APIAdminEmailTest(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "INVALID_FIELD") {
		t.Fatalf("unknown field response=%d %s", response.Code, response.Body.String())
	}
	request = withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/test", nil), &service.TokenRecord{OwnerType: "user", OwnerID: adminID})
	response = httptest.NewRecorder()
	h.APIAdminEmailTest(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("non-admin token response=%d %s", response.Code, response.Body.String())
	}
}

func TestAPIAdminEmailTemplateTestValidatesAdminRecipientAndFields(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	seedAdminSession(t, h, authService)
	var adminID int64
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM admins LIMIT 1`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	request := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/templates/password_reset/test", strings.NewReader(`{"to":"bad address"}`)), &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	request.SetPathValue("name", "password_reset")
	response := httptest.NewRecorder()
	h.APIAdminEmailTemplateTestAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "INVALID_FIELD") {
		t.Fatalf("invalid recipient status=%d body=%s", response.Code, response.Body.String())
	}
	request = withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/templates/password_reset/test", strings.NewReader(`{"to":"user@example.com","unexpected":true}`)), &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	request.SetPathValue("name", "password_reset")
	response = httptest.NewRecorder()
	h.APIAdminEmailTemplateTestAPI(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_JSON") {
		t.Fatalf("unknown field status=%d body=%s", response.Code, response.Body.String())
	}
	request = withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/templates/password_reset/test", strings.NewReader(`{"to":"user@example.com"}`)), &service.TokenRecord{OwnerType: "user", OwnerID: adminID})
	request.SetPathValue("name", "password_reset")
	response = httptest.NewRecorder()
	h.APIAdminEmailTemplateTestAPI(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("non-admin token status=%d body=%s", response.Code, response.Body.String())
	}
}
