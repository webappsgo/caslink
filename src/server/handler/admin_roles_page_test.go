package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminRolesPageRendersAndCreatesRoleWithoutJavaScript(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{
		{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}},
		{Name: "user", Permissions: []string{"read"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.userRoleService.Create(t.Context(), "reviewer", []string{"read"}); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/users/roles", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.AdminRolesPage(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body: %s", w.Code, w.Body.String())
	}
	for _, fragment := range []string{`method="post"`, `name="permissions"`, `/users/roles/`, "Role Management"} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("roles page missing %q", fragment)
		}
	}
	form := url.Values{"action": {"create"}, "name": {"content-editor"}, "permissions": {"read", "write"}}
	r = httptest.NewRequest(http.MethodPost, "/server/admin/users/roles", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.AdminRolesPage(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/admin/users/roles?saved=1" {
		t.Fatalf("POST status/location = %d %q; body: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	roles, err := h.userRoleService.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, role := range roles {
		if role.Name == "content-editor" && len(role.Permissions) == 2 {
			found = true
		}
	}
	if !found {
		t.Fatal("created role was not persisted")
	}
}

func TestAdminRoleDetailRequiresTypedConfirmationForDelete(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{
		{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}},
		{Name: "user", Permissions: []string{"read"}},
	}); err != nil {
		t.Fatal(err)
	}
	role, err := h.userRoleService.Create(t.Context(), "reviewer", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	router := chi.NewRouter()
	router.Get("/server/admin/users/roles/{id}", h.AdminRoleDetail)
	router.Post("/server/admin/users/roles/{id}/delete", h.AdminRoleDelete)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users/roles/"+role.ID, nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("role detail GET status = %d; body: %s", response.Code, response.Body.String())
	}
	for _, fragment := range []string{`name="confirm"`, `name="replacement_role_id"`, "reviewer"} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("role detail missing %q", fragment)
		}
	}
	form := url.Values{"confirm": {"wrong"}, "replacement_role_id": {"user"}}
	request = httptest.NewRequest(http.MethodPost, "/server/admin/users/roles/"+role.ID+"/delete", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad confirmation status = %d; want %d", response.Code, http.StatusUnprocessableEntity)
	}
	if _, err := h.userRoleService.Get(t.Context(), role.ID); err != nil {
		t.Fatalf("role deleted after bad confirmation: %v", err)
	}
}
