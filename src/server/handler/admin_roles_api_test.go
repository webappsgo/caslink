package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIServerRolesValidationErrorIsLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/roles?lang=fr", strings.NewReader(`{"name":"!","permissions":[]}`))
	request = withAdminTokenOwner(request, 1)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIServerRoles)).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("role validation status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIServerRolesCRUDAndBuiltinProtection(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{
		{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}},
		{Name: "user", Permissions: []string{"read"}},
	}); err != nil {
		t.Fatalf("seed roles: %v", err)
	}
	create := httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader(`{"name":"Reviewer","permissions":["read","moderate"]}`))
	create = withAdminTokenOwner(create, 1)
	created := httptest.NewRecorder()
	h.APIServerRoles(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var createEnvelope struct {
		OK   bool             `json:"ok"`
		Data service.UserRole `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	roleID := createEnvelope.Data.ID
	if !createEnvelope.OK || roleID == "" || createEnvelope.Data.Name != "reviewer" || createEnvelope.Data.Builtin {
		t.Fatalf("unexpected created role: %+v", createEnvelope)
	}

	update := httptest.NewRequest(http.MethodPatch, "/roles/"+roleID, strings.NewReader(`{"name":"reviewer-plus","permissions":["read","write"]}`))
	update = withAdminTokenOwner(update, 1)
	update = withRoleID(update, roleID)
	updated := httptest.NewRecorder()
	h.APIServerRole(updated, update)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "reviewer-plus") {
		t.Fatalf("update status=%d body=%s", updated.Code, updated.Body.String())
	}

	builtinUpdate := httptest.NewRequest(http.MethodPatch, "/roles/admin", strings.NewReader(`{"name":"renamed-admin"}`))
	builtinUpdate = withAdminTokenOwner(builtinUpdate, 1)
	builtinUpdate = withRoleID(builtinUpdate, "admin")
	builtinResponse := httptest.NewRecorder()
	h.APIServerRole(builtinResponse, builtinUpdate)
	if builtinResponse.Code != http.StatusConflict {
		t.Fatalf("built-in rename status=%d body=%s", builtinResponse.Code, builtinResponse.Body.String())
	}

	deleteRequest := httptest.NewRequest(http.MethodDelete, "/roles/"+roleID, strings.NewReader(`{"replacement_role_id":"user"}`))
	deleteRequest = withAdminTokenOwner(deleteRequest, 1)
	deleteRequest = withRoleID(deleteRequest, roleID)
	deleted := httptest.NewRecorder()
	h.APIServerRole(deleted, deleteRequest)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
}

func TestAPIServerRoleRejectsStaleIDsAndUnknownPermissions(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}, {Name: "user", Permissions: []string{"read"}}}); err != nil {
		t.Fatalf("seed roles: %v", err)
	}
	unknownPermission := httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader(`{"name":"bad","permissions":["superuser"]}`))
	unknownPermission = withAdminTokenOwner(unknownPermission, 1)
	invalid := httptest.NewRecorder()
	h.APIServerRoles(invalid, unknownPermission)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown permission status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	stale := httptest.NewRequest(http.MethodPatch, "/roles/stale", strings.NewReader(`{"permissions":["read"]}`))
	stale = withAdminTokenOwner(stale, 1)
	stale = withRoleID(stale, "stale")
	staleResponse := httptest.NewRecorder()
	h.APIServerRole(staleResponse, stale)
	if staleResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stale role status=%d body=%s", staleResponse.Code, staleResponse.Body.String())
	}
}

func TestAPIServerRolesEnforcesTokenScopes(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}, {Name: "user", Permissions: []string{"read"}}}); err != nil {
		t.Fatal(err)
	}
	readRequest := httptest.NewRequest(http.MethodGet, "/roles", nil)
	readRecord := &service.TokenRecord{OwnerType: "admin", OwnerID: 1, Scope: "read"}
	readRequest = readRequest.WithContext(context.WithValue(readRequest.Context(), BearerContextKey, readRecord))
	readResponse := httptest.NewRecorder()
	h.APIServerRoles(readResponse, readRequest)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("read-scoped list status=%d body=%s", readResponse.Code, readResponse.Body.String())
	}
	mutations := []struct {
		method string
		path   string
		roleID string
		body   string
		handle http.HandlerFunc
	}{
		{method: http.MethodPost, path: "/roles", body: `{"name":"restricted","permissions":["read"]}`, handle: h.APIServerRoles},
		{method: http.MethodPatch, path: "/roles/user", roleID: "user", body: `{"permissions":["read","write"]}`, handle: h.APIServerRole},
		{method: http.MethodDelete, path: "/roles/user", roleID: "user", body: `{"replacement_role_id":"admin"}`, handle: h.APIServerRole},
	}
	for _, scope := range []string{"read", "read-write", "agent"} {
		for _, mutation := range mutations {
			request := httptest.NewRequest(mutation.method, mutation.path, strings.NewReader(mutation.body))
			record := &service.TokenRecord{OwnerType: "admin", OwnerID: 1, Scope: scope}
			request = request.WithContext(context.WithValue(request.Context(), BearerContextKey, record))
			if mutation.roleID != "" {
				request = withRoleID(request, mutation.roleID)
			}
			response := httptest.NewRecorder()
			mutation.handle(response, request)
			if response.Code != http.StatusForbidden {
				t.Errorf("%s-scoped %s status=%d body=%s", scope, mutation.method, response.Code, response.Body.String())
			}
		}
	}
}

func withRoleID(request *http.Request, id string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}
