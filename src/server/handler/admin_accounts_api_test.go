package handler

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

type deadlineRecordingHandlerDB struct {
	store.DatabaseAccess
	deadline    time.Time
	hasDeadline bool
}

func (db *deadlineRecordingHandlerDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	db.deadline, db.hasDeadline = ctx.Deadline()
	return db.DatabaseAccess.QueryRowContext(ctx, query, args...)
}

func TestAdminSessionCountUsesFiveSecondDeadline(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	db := &deadlineRecordingHandlerDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = db
	if _, err := h.adminSessionCount(context.Background(), 1); err != nil {
		t.Fatalf("adminSessionCount: %v", err)
	}
	remaining := time.Until(db.deadline)
	if !db.hasDeadline || remaining < 4*time.Second || remaining > 5*time.Second {
		t.Fatalf("query deadline present=%v remaining=%s, want within 1s of 5s", db.hasDeadline, remaining)
	}
}

func TestAdminAccountAPIDisableEnableDeleteLifecycle(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "primary", "PrimaryPass123!", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username,email,password_hash,is_primary) VALUES (?,?,?,0)`, "additional", "additional@caslink.test", "unused"); err != nil {
		t.Fatal(err)
	}
	additional, err := auth.GetAdminByUsername(t.Context(), "additional")
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.CreateSession(t.Context(), additional.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	token, err := h.tokenService.CreateToken(t.Context(), additional.ID, "admin", "additional", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminRequest := func(method, path, username string) *http.Request {
		request := httptest.NewRequest(method, path, strings.NewReader(`{"reason":"routine access review"}`))
		return withChiParam(withAdminTokenOwner(request, 1), "username", username)
	}

	disabled := httptest.NewRecorder()
	h.APIDisableAdmin(disabled, adminRequest(http.MethodPost, "/api/v1/server/admin/admins/additional/disable", "additional"))
	if disabled.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, disabled.Body.String()), `"status":"disabled"`) || !strings.Contains(compactJSONForTest(t, disabled.Body.String()), `"active_sessions_revoked":1`) || !strings.Contains(compactJSONForTest(t, disabled.Body.String()), `"changed":true`) {
		t.Fatalf("disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	if got := disabled.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("disable Clear-Site-Data=%q", got)
	}
	if _, err := auth.ValidateSession(t.Context(), session); err == nil {
		t.Fatal("disabled administrator session remained valid")
	}
	if _, err := h.tokenService.ValidateToken(t.Context(), token); err == nil {
		t.Fatal("disabled administrator API token remained valid")
	}
	idempotentDisable := httptest.NewRecorder()
	h.APIDisableAdmin(idempotentDisable, adminRequest(http.MethodPost, "/api/v1/server/admin/admins/additional/disable", "additional"))
	idempotentJSON := compactJSONForTest(t, idempotentDisable.Body.String())
	if idempotentDisable.Code != http.StatusOK || !strings.Contains(idempotentJSON, `"changed":false`) || !strings.Contains(idempotentJSON, `"active_sessions_revoked":0`) {
		t.Fatalf("idempotent disable status=%d body=%s", idempotentDisable.Code, idempotentDisable.Body.String())
	}

	enabled := httptest.NewRecorder()
	h.APIEnableAdmin(enabled, adminRequest(http.MethodPost, "/api/v1/server/admin/admins/additional/enable", "additional"))
	if enabled.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, enabled.Body.String()), `"status":"enabled"`) {
		t.Fatalf("enable status=%d body=%s", enabled.Code, enabled.Body.String())
	}
	if _, err := h.tokenService.ValidateToken(t.Context(), token); err == nil {
		t.Fatal("revoked administrator API token was restored after enabling")
	}

	deleted := httptest.NewRecorder()
	h.APIDeleteAdmin(deleted, adminRequest(http.MethodDelete, "/api/v1/server/admin/admins/additional", "additional"))
	if deleted.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, deleted.Body.String()), `"deleted":true`) {
		t.Fatalf("delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	if got := deleted.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("delete Clear-Site-Data=%q, want enabled project constant", got)
	}
	if _, err := auth.GetAdminByUsername(t.Context(), "additional"); err == nil {
		t.Fatal("deleted administrator remained in the account table")
	}
	if _, err := h.tokenService.ValidateToken(t.Context(), token); err == nil {
		t.Fatal("deleted administrator API token remained valid")
	}
	var deletedEvents, revokedEvents int
	if err := st.ServerDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action='admin.deleted' AND details LIKE '%deleted_admin_username=additional%'`).Scan(&deletedEvents); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action='admin.session_revoked' AND details LIKE '%admin_username=additional%'`).Scan(&revokedEvents); err != nil {
		t.Fatal(err)
	}
	if deletedEvents != 1 || revokedEvents != 1 {
		t.Fatalf("admin audit events deleted=%d revoked=%d, want one each", deletedEvents, revokedEvents)
	}
}

func TestAdminAccountAPIRequiresDisableReason(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "primary", "PrimaryPass123!", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"", "short", strings.Repeat("x", 501)} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/admins/additional/disable", strings.NewReader(`{"reason":"`+reason+`"}`))
		request = withAdminTokenOwner(request, 1)
		request = withChiParam(request, "username", "additional")
		response := httptest.NewRecorder()
		h.APIDisableAdmin(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("reason length %d status=%d body=%s", len(reason), response.Code, response.Body.String())
		}
	}
}

func TestAdminAccountAPIAllowsAnotherAdminToDisablePrimary(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "primary", "PrimaryPass123!", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username,email,password_hash,is_primary) VALUES (?,?,?,0)`, "operator", "operator@caslink.test", "unused"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/admins/primary/disable", strings.NewReader(`{"reason":"security incident"}`))
	request = withAdminTokenOwner(request, 2)
	request = withChiParam(request, "username", "primary")
	response := httptest.NewRecorder()
	h.APIDisableAdmin(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"status":"disabled"`) {
		t.Fatalf("disable primary status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminAccountAPIProtectsPrimaryAdmin(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "primary", "PrimaryPass123!", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name   string
		method string
		run    func(http.ResponseWriter, *http.Request)
	}{
		{name: "disable", method: http.MethodPost, run: h.APIDisableAdmin},
		{name: "delete", method: http.MethodDelete, run: h.APIDeleteAdmin},
	} {
		t.Run(operation.name, func(t *testing.T) {
			request := httptest.NewRequest(operation.method, "/api/v1/server/admin/admins/primary", nil)
			if operation.name == "disable" {
				request = httptest.NewRequest(operation.method, "/api/v1/server/admin/admins/primary", strings.NewReader(`{"reason":"protect the primary account"}`))
				request.Header.Set("Content-Type", "application/json")
			}
			request = withAdminTokenOwner(request, 1)
			request = withChiParam(request, "username", "primary")
			response := httptest.NewRecorder()
			operation.run(response, request)
			if response.Code != http.StatusConflict {
				t.Fatalf("primary %s status=%d body=%s", operation.name, response.Code, response.Body.String())
			}
		})
	}
}
