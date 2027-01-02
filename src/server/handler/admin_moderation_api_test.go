package handler

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAPIUserDetailIncludesAssignedRoleWithoutUnspecifiedActivityShape(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "detail-contract-user", "detail-contract@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.userRoleService.Create(t.Context(), "detail-reviewer", []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.userAdminService.AssignUserRole(t.Context(), user.ID, "detail-reviewer"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO user_activity(user_id,event_type,result) VALUES(?,'login','success')`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO user_api_daily_counts(user_id,day,requests) VALUES(?,?,1)`, user.ID, time.Now().UTC().Format("2006-01-02")); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/moderation/users/"+id, nil), "id", id)
	response := httptest.NewRecorder()
	h.APIUserDetail(response, request)
	body := compactJSONForTest(t, response.Body.String())
	if response.Code != http.StatusOK || !strings.Contains(body, `"role":"detail-reviewer"`) {
		t.Fatalf("detail response status=%d body=%s", response.Code, body)
	}
	for _, forbidden := range []string{"login_events", "api_requests_daily", "user_activity", "user_api_daily_counts", "192.0.2."} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("detail response exposed unspecified activity shape or private data %q: %s", forbidden, body)
		}
	}
}

func TestAPIDisableAndEnableUserModeration(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "mira-north", "moderated@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateUserSession(t.Context(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	id := strconv.FormatInt(user.ID, 10)
	disable := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/"+id+"/disable", nil)
	disable = withChiParam(disable, "id", id)
	disabled := httptest.NewRecorder()
	h.APIDisableUser(disabled, disable)
	if disabled.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, disabled.Body.String()), `"status":"disabled"`) {
		t.Fatalf("disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	if got := disabled.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("disable Clear-Site-Data=%q", got)
	}
	if _, err := auth.ValidateUserSession(t.Context(), sessionID); err == nil {
		t.Fatal("disabled user's session remained valid")
	}
	if _, err := auth.AuthenticateUser(t.Context(), user.Username, "correct-horse-battery"); err == nil {
		t.Fatal("disabled user authenticated successfully")
	}
	if _, err := auth.GetUserByID(t.Context(), user.ID); err == nil {
		t.Fatal("disabled user API token owner remained available")
	}
	var sessions int
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM user_sessions WHERE user_id = ?`, user.ID).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 {
		t.Fatalf("active session count=%d, want 0", sessions)
	}

	enable := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/"+id+"/enable", nil)
	enable = withChiParam(enable, "id", id)
	enabled := httptest.NewRecorder()
	h.APIEnableUser(enabled, enable)
	if enabled.Code != http.StatusOK {
		t.Fatalf("enable status=%d body=%s", enabled.Code, enabled.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(enabled.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || response.Data.ID != id || response.Data.Status != "active" {
		t.Fatalf("unexpected enable response: %+v", response)
	}
	events, _, err := h.auditService.ListEvents(t.Context(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	var suspendedEvent, unsuspendedEvent bool
	for _, event := range events {
		if event.Resource != "user:"+id {
			continue
		}
		suspendedEvent = suspendedEvent || (event.Action == "user.suspended" && strings.Contains(event.Details, "reason="))
		unsuspendedEvent = unsuspendedEvent || (event.Action == "user.unsuspended" && strings.Contains(event.Details, "unsuspended_by="))
	}
	if !suspendedEvent || !unsuspendedEvent {
		t.Fatalf("canonical suspension events missing: suspended=%t unsuspended=%t events=%+v", suspendedEvent, unsuspendedEvent, events)
	}
}

func TestAPIEnableUserPreservesPendingEmailVerification(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "pending-user", "pending@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.CreateUserEmailVerification(t.Context(), user.ID, user.Email, 48*time.Hour); err != nil {
		t.Fatal(err)
	}

	id := strconv.FormatInt(user.ID, 10)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/"+id+"/enable", nil)
	request = withChiParam(request, "id", id)
	response := httptest.NewRecorder()
	h.APIEnableUser(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"status":"pending_verification"`) {
		t.Fatalf("enable status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIModeratedUserSessionRevokeAndRoleAssignment(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "api-actions-user", "api-actions@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.userRoleService.Create(t.Context(), "api-reviewer", []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUserSession(t.Context(), user.ID, false); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	revoke := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/"+id+"/sessions/revoke", nil), "id", id)
	revokeResponse := httptest.NewRecorder()
	h.APIRevokeModeratedUserSessions(revokeResponse, revoke)
	if revokeResponse.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, revokeResponse.Body.String()), `"revoked":1`) {
		t.Fatalf("revoke status=%d body=%s", revokeResponse.Code, revokeResponse.Body.String())
	}
	if got := revokeResponse.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("revoke Clear-Site-Data=%q", got)
	}
	bodyRevoke := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/"+id+"/sessions/revoke", strings.NewReader(`{}`)), "id", id)
	bodyRevokeResponse := httptest.NewRecorder()
	h.APIRevokeModeratedUserSessions(bodyRevokeResponse, bodyRevoke)
	if bodyRevokeResponse.Code != http.StatusBadRequest {
		t.Fatalf("bodyful session revoke status=%d body=%s", bodyRevokeResponse.Code, bodyRevokeResponse.Body.String())
	}

	role := withChiParam(httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/moderation/users/"+id+"/role", strings.NewReader(`{"role":"api-reviewer"}`)), "id", id)
	role.Header.Set("Content-Type", "application/json")
	roleResponse := httptest.NewRecorder()
	h.APIAssignModeratedUserRole(roleResponse, role)
	if roleResponse.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, roleResponse.Body.String()), `"role":"api-reviewer"`) {
		t.Fatalf("role status=%d body=%s", roleResponse.Code, roleResponse.Body.String())
	}

	invalid := withChiParam(httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/moderation/users/"+id+"/role", strings.NewReader(`{"role":"api-reviewer","extra":true}`)), "id", id)
	invalid.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	h.APIAssignModeratedUserRole(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("extra role field status=%d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	events, _, err := h.auditService.ListEvents(t.Context(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	var revokedEvent, roleEvent bool
	for _, event := range events {
		if event.Resource != "user:"+id {
			continue
		}
		revokedEvent = revokedEvent || (event.Action == "user.sessions_revoked" && strings.Contains(event.Details, "revoked=1"))
		roleEvent = roleEvent || (event.Action == "user.role_changed" && strings.Contains(event.Details, "new_role=api-reviewer"))
	}
	if !revokedEvent || !roleEvent {
		t.Fatalf("API moderation audit events missing: revoked=%t role=%t events=%+v", revokedEvent, roleEvent, events)
	}
}

func TestAPIDeleteModeratedUserRequiresConfirmationAndRevokesAccess(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "delete-review-user", "delete-review@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateUserSession(t.Context(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	bad := withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/moderation/users/"+id, strings.NewReader(`{"confirm":true,"username":"wrong","reason":"valid reason for deletion"}`)), "id", id)
	badResponse := httptest.NewRecorder()
	h.APIDeleteModeratedUser(badResponse, bad)
	if badResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong username status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	request := withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/moderation/users/"+id, strings.NewReader(`{"confirm":true,"username":"delete-review-user","reason":"valid reason for deletion"}`)), "id", id)
	response := httptest.NewRecorder()
	h.APIDeleteModeratedUser(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` || !strings.Contains(response.Body.String(), `"status": "deleted"`) || !strings.Contains(response.Body.String(), `"purge_after":`) {
		t.Fatalf("delete status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if _, err := auth.ValidateUserSession(t.Context(), sessionID); err == nil {
		t.Fatal("deleted user's session remained valid")
	}
	if _, err := auth.AuthenticateUser(t.Context(), user.Username, "correct-horse-battery"); err == nil {
		t.Fatal("deleted user authenticated successfully")
	}
	var deletedAt, purgeAfter string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT deleted_at,purge_after FROM users WHERE id=?`, user.ID).Scan(&deletedAt, &purgeAfter); err != nil {
		t.Fatal(err)
	}
	if deletedAt == "" || purgeAfter == "" {
		t.Fatalf("soft deletion timestamps are empty: deleted_at=%q purge_after=%q", deletedAt, purgeAfter)
	}
	adminCookie := seedAdminSession(t, h, auth)
	detail := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+id, nil), "id", id)
	detail.AddCookie(adminCookie)
	detailResponse := httptest.NewRecorder()
	h.ConfigModerationUserDetail(detailResponse, detail)
	if detailResponse.Code != http.StatusOK || strings.Contains(detailResponse.Body.String(), "/moderation/users/"+id+"/enable") || strings.Contains(detailResponse.Body.String(), "/moderation/users/"+id+"/role") || strings.Contains(detailResponse.Body.String(), "/moderation/users/"+id+"/delete") {
		t.Fatalf("deleted account still exposes moderator actions: status=%d body=%s", detailResponse.Code, detailResponse.Body.String())
	}
	list := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users?q=delete-review-user", nil)
	list.AddCookie(adminCookie)
	listResponse := httptest.NewRecorder()
	h.ConfigModerationUsers(listResponse, list)
	if listResponse.Code != http.StatusOK || strings.Contains(listResponse.Body.String(), "/moderation/users/"+id+"/enable") || strings.Contains(listResponse.Body.String(), "/moderation/users/"+id+"/disable") {
		t.Fatalf("deleted account list status/action mismatch: status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}
	duplicate := withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/moderation/users/"+id, strings.NewReader(`{"confirm":true,"username":"delete-review-user","reason":"valid reason for deletion"}`)), "id", id)
	duplicateResponse := httptest.NewRecorder()
	h.APIDeleteModeratedUser(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate delete status=%d body=%s", duplicateResponse.Code, duplicateResponse.Body.String())
	}
	for _, action := range []struct {
		method  string
		suffix  string
		handler http.HandlerFunc
	}{
		{http.MethodPost, "/disable", h.APIDisableUser},
		{http.MethodPost, "/enable", h.APIEnableUser},
	} {
		change := withChiParam(httptest.NewRequest(action.method, "/api/v1/server/admin/moderation/users/"+id+action.suffix, nil), "id", id)
		changeResponse := httptest.NewRecorder()
		action.handler(changeResponse, change)
		if changeResponse.Code != http.StatusConflict {
			t.Fatalf("deleted user %s status=%d body=%s", action.suffix, changeResponse.Code, changeResponse.Body.String())
		}
	}
}

func TestAPIDeleteModeratedOrganizationOwnerReturnsTransferConflict(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "org-owner-review", "org-owner-review@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO organizations(name,slug,owner_id) VALUES('Owned','owned-review-org',?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/moderation/users/"+id, strings.NewReader(`{"confirm":true,"username":"org-owner-review","reason":"valid moderation deletion reason"}`)), "id", id)
	response := httptest.NewRecorder()
	h.APIDeleteModeratedUser(response, request)
	var errorBody struct {
		Error   string `json:"error"`
		Details struct {
			OwnedOrgs []string `json:"owned_orgs"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &errorBody); err != nil {
		t.Fatalf("decode owner deletion response: %v; body=%s", err, response.Body.String())
	}
	if response.Code != http.StatusConflict || errorBody.Error != "ORG_OWNERSHIP_TRANSFER_REQUIRED" || len(errorBody.Details.OwnedOrgs) != 1 || errorBody.Details.OwnedOrgs[0] != "owned-review-org" {
		t.Fatalf("owner delete status=%d body=%s", response.Code, response.Body.String())
	}
	var deletedAt sql.NullString
	var suspended, requests int
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT deleted_at,suspended FROM users WHERE id=?`, user.ID).Scan(&deletedAt, &suspended); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM privacy_requests WHERE user_id=? AND kind='delete'`, user.ID).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if deletedAt.Valid || suspended != 0 || requests != 0 {
		t.Fatalf("owner changed after rejected deletion: deleted_at=%v suspended=%d requests=%d", deletedAt, suspended, requests)
	}
}
