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

func TestModeratedPasswordResetAPIErrorIsLocalized(t *testing.T) {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", "not-an-id")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/not-an-id/password-reset?lang=fr", nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc((&AdminHandler{}).APISendModeratedUserPasswordReset)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.invalid_format")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French password reset error missing translated message %q: %s", want, response.Body.String())
	}
}
