package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestAdminServerAdminManageValidatesReasonAndConfirmation(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username, email, password_hash, is_primary) VALUES (?, ?, ?, 0)`, "additional", "additional@caslink.test", "unused"); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/admin/admins/manage", h.AdminServerAdminManage)
	post := func(form url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/admin/admins/manage", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if response := post(url.Values{"username": {"additional"}, "action": {"disable"}, "reason": {"short"}}); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reason status = %d; want %d", response.Code, http.StatusUnprocessableEntity)
	}
	if response := post(url.Values{"username": {"additional"}, "action": {"delete"}, "confirm": {"different"}}); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("confirmation mismatch status = %d; want %d", response.Code, http.StatusUnprocessableEntity)
	}
}

func TestAdminServerAdminManageDisablesEnablesAndDeletesByUsername(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username, email, password_hash, is_primary) VALUES (?, ?, ?, 0)`, "additional", "additional@caslink.test", "unused"); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/admin/admins/manage", h.AdminServerAdminManage)
	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/admin/admins/manage", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	for _, action := range []string{"disable", "enable", "delete"} {
		values := url.Values{"username": {"additional"}, "action": {action}}
		if action == "disable" || action == "enable" {
			values.Set("reason", "verified maintenance action")
		}
		if action == "delete" {
			values.Set("confirm", "additional")
		}
		response := post(values)
		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s status = %d, body=%s; want %d", action, response.Code, response.Body.String(), http.StatusSeeOther)
		}
		if (action == "disable" || action == "delete") && response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
			t.Fatalf("%s Clear-Site-Data=%q", action, response.Header().Get("Clear-Site-Data"))
		}
	}
	var count int
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM admins WHERE username=?`, "additional").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("deleted administrator still exists, count=%d", count)
	}
}

func TestAdminServerAdminManageValidationUsesLocale(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username, email, password_hash, is_primary) VALUES (?, ?, ?, 0)`, "additional", "additional@caslink.test", "unused"); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/admin/admins/manage", h.AdminServerAdminManage)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/admins/manage?lang=fr", strings.NewReader("username=additional&action=disable&reason=short"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(router).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if want := i18n.T("fr", "errors.invalid_format"); !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French validation error %q missing: %s", want, response.Body.String())
	}
}
