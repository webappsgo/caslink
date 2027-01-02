package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestAPIAdminEmailTemplatesCRUDAndPreview(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	getList := httptest.NewRecorder()
	h.APIAdminEmailTemplates(getList, httptest.NewRequest(http.MethodGet, "/email/templates", nil))
	if getList.Code != http.StatusOK || !strings.Contains(getList.Body.String(), "password_reset") {
		t.Fatalf("list: %d %s", getList.Code, getList.Body.String())
	}
	content := `{"template":"Subject: Reset {app_name}\n---\nHello {recipient_email}"}`
	updated := httptest.NewRecorder()
	h.APIAdminEmailTemplates(updated, emailTemplateRouteRequest(http.MethodPut, "/email/templates/password_reset", "password_reset", content))
	if updated.Code != http.StatusOK {
		t.Fatalf("update: %d %s", updated.Code, updated.Body.String())
	}
	preview := httptest.NewRecorder()
	h.APIAdminEmailTemplates(preview, emailTemplateRouteRequest(http.MethodPost, "/email/templates/password_reset/preview", "password_reset", content))
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "user@example.com") {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body.String())
	}
	reset := httptest.NewRecorder()
	h.APIAdminEmailTemplates(reset, emailTemplateRouteRequest(http.MethodPost, "/email/templates/password_reset/reset", "password_reset", ""))
	if reset.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", reset.Code, reset.Body.String())
	}
}

func TestEmailTemplateAdminPageHasNoJSForms(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/admin/email/templates", nil)
	request.AddCookie(seedAdminSession(t, h, authService))
	h.AdminEmailTemplates(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "<table") || !strings.Contains(recorder.Body.String(), "/email/templates/password_reset") {
		t.Fatalf("template list did not render: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestEmailTemplateAdminDetailUsesDeclaredActions(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	request := emailTemplateRouteRequest(http.MethodGet, "/server/admin/email/templates/password_reset", "password_reset", "")
	request.AddCookie(seedAdminSession(t, h, authService))
	response := httptest.NewRecorder()
	h.AdminEmailTemplates(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "action=\"/server/admin/email/templates/password_reset\"") || !strings.Contains(response.Body.String(), "action=\"/server/admin/email/templates/password_reset/preview\"") || !strings.Contains(response.Body.String(), "action=\"/server/admin/email/templates/password_reset/test\"") || !strings.Contains(response.Body.String(), "action=\"/server/admin/email/templates/password_reset/reset\"") {
		t.Fatalf("template detail actions did not match the declared routes: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestEmailTemplateAdminDetailSanitizesPersistedContent(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	value := "Subject: Notice\n---\nHello {recipient_email}. Open https://example.test/?token=qzemail123&keep=yes from /etc/caslink and 10.0.0.9"
	if err := h.emailTemplates.Save("password_reset", value); err != nil {
		t.Fatal(err)
	}
	request := emailTemplateRouteRequest(http.MethodGet, "/server/admin/email/templates/password_reset", "password_reset", "")
	request.AddCookie(seedAdminSession(t, h, authService))
	response := httptest.NewRecorder()
	h.AdminEmailTemplates(response, request)
	body := response.Body.String()
	for _, forbidden := range []string{"qzemail123", "/etc/caslink", "10.0.0.9"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("email template page exposed %q", forbidden)
		}
	}
	if !strings.Contains(body, "keep=yes") {
		t.Fatal("email template page omitted safe query context")
	}
}

func TestEmailTemplateAdminDetailLocalizesTestControls(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	request := emailTemplateRouteRequest(http.MethodGet, "/server/admin/email/templates/password_reset?lang=fr", "password_reset", "")
	request.AddCookie(seedAdminSession(t, h, authService))
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminEmailTemplates)).ServeHTTP(response, request)
	body := response.Body.String()
	for _, want := range []string{
		"Modèle d’e-mail : password_reset",
		`<label for="email-test-to">Destinataire du test</label>`,
		">Envoyer un test</button>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized email template editor is missing %q", want)
		}
	}
	for _, unexpected := range []string{"Email template", "Test recipient", "Send Test"} {
		if strings.Contains(body, unexpected) {
			t.Errorf("localized email template editor contains untranslated text %q", unexpected)
		}
	}
}

func TestAPIAdminEmailTemplateRejectsUnknownVariable(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := emailTemplateRouteRequest(http.MethodPut, "/email/templates/password_reset", "password_reset", `{"template":"Subject: Reset\n---\n{recipient_email} {app_nam}"}`)
	response := httptest.NewRecorder()
	h.APIAdminEmailTemplates(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Did you mean {app_name}") {
		t.Fatalf("status=%d response=%s", response.Code, response.Body.String())
	}
}

func emailTemplateRouteRequest(method, path, name, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	route := chi.NewRouteContext()
	route.URLParams.Add("name", name)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}
