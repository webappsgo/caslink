package handler

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestConfigModerationUsersListsUsersAndNoJSStateActions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "review-user", "review@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users?q=review", nil)
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUsers(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "review-user") || !strings.Contains(body, "/server/admin/moderation/users/"+strconv.FormatInt(user.ID, 10)+"/disable") {
		t.Fatalf("moderation page status=%d body=%s", response.Code, body)
	}
}

func TestConfigModerationUsersRendersLocalizedEmptyAndSearchStates(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	requestPage := func(path string) string {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.AddCookie(adminCookie)
		response := httptest.NewRecorder()
		i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationUsers)).ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("moderation users page status = %d: %s", response.Code, response.Body.String())
		}
		return response.Body.String()
	}

	emptyBody := requestPage("/server/admin/moderation/users?lang=fr")
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("fr", "admin.user_list.empty"),
		i18n.T("fr", "admin.user_list.empty_message"),
		`href="/server/admin/users/invites"`,
		i18n.T("fr", "admin.user_list.invite_first_user"),
	} {
		if !strings.Contains(emptyBody, expected) {
			t.Errorf("French empty moderation list missing %q: %s", expected, emptyBody)
		}
	}
	if strings.Contains(emptyBody, `class="data-table"`) {
		t.Fatal("empty moderation user list rendered a blank table")
	}

	searchBody := requestPage("/server/admin/moderation/users?lang=fr&q=%3Cneedle%3E")
	queryTitle := strings.Replace(i18n.T("fr", "admin.user_list.no_results_for"), "{query}", "&lt;needle&gt;", 1)
	for _, expected := range []string{
		`class="empty-state"`,
		queryTitle,
		i18n.T("fr", "admin.user_list.no_results_message"),
		`href="/server/admin/moderation/users"`,
		i18n.T("fr", "admin.user_list.clear_search"),
	} {
		if !strings.Contains(searchBody, expected) {
			t.Errorf("French no-results moderation state missing %q: %s", expected, searchBody)
		}
	}
	if strings.Contains(searchBody, "<needle>") || strings.Contains(searchBody, `class="data-table"`) {
		t.Fatal("no-results state exposed raw query text or rendered a blank table")
	}
}

func TestConfigModerationUserDetailMasksEmailAndShowsSessions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "detail-user", "detail@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUserSession(t.Context(), user.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `INSERT INTO user_activity(user_id,event_type,result,created_at) VALUES(?,'login','failure',?)`, user.ID, time.Now().UTC().Unix()-60); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `INSERT INTO user_api_daily_counts(user_id,day,requests) VALUES(?,?,?)`, user.ID, time.Now().UTC().Format("2006-01-02"), 3); err != nil {
		t.Fatal(err)
	}
	request := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+strconv.FormatInt(user.ID, 10), nil), "id", strconv.FormatInt(user.ID, 10))
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUserDetail(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "d***l@e***.test") || strings.Contains(body, "detail@example.test") || !strings.Contains(body, "Active sessions") || !strings.Contains(body, "Login history") || !strings.Contains(body, "Daily API requests") || !strings.Contains(body, "Successful") || !strings.Contains(body, "Failed") || !strings.Contains(body, ">3</td>") || !strings.Contains(body, `alt="Avatar"`) || !strings.Contains(body, "/password-reset") || !strings.Contains(body, `name="reason"`) {
		t.Fatalf("moderation detail status=%d body=%s", response.Code, body)
	}
	frenchRequest := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+strconv.FormatInt(user.ID, 10)+"?lang=fr", nil), "id", strconv.FormatInt(user.ID, 10))
	frenchRequest.AddCookie(adminCookie)
	frenchResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationUserDetail)).ServeHTTP(frenchResponse, frenchRequest)
	frenchBody := frenchResponse.Body.String()
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchBody, "Envoyer la réinitialisation du mot de passe") || !strings.Contains(frenchBody, "Envoyer le lien de réinitialisation") || strings.Contains(frenchBody, "Send Password Reset") || strings.Contains(frenchBody, "Send Reset Link") || !strings.Contains(frenchBody, `<label for="password-reset-reason">Motif</label><textarea id="password-reset-reason"`) {
		t.Fatalf("localized moderation detail status=%d body=%s", frenchResponse.Code, frenchBody)
	}
	emptyUser, err := auth.RegisterUser(t.Context(), "empty-sessions-user", "empty-sessions@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	emptyID := strconv.FormatInt(emptyUser.ID, 10)
	emptyRequest := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+emptyID, nil), "id", emptyID)
	emptyRequest.AddCookie(adminCookie)
	emptyResponse := httptest.NewRecorder()
	h.ConfigModerationUserDetail(emptyResponse, emptyRequest)
	if emptyResponse.Code != http.StatusOK || !strings.Contains(emptyResponse.Body.String(), "No active sessions found.") {
		t.Fatalf("empty session detail status=%d body=%s", emptyResponse.Code, emptyResponse.Body.String())
	}
}

func TestConfigModerationUserDeleteRendersOwnedOrganizationsWithoutChangingAccount(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "web-org-owner", "web-org-owner@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO organizations(name,slug,owner_id) VALUES('Owned','owned-web-org',?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/delete", strings.NewReader("confirm=web-org-owner&reason=valid+moderation+deletion+reason")), "id", id)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUserDelete(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "Transfer ownership of each listed organization") || !strings.Contains(response.Body.String(), `href="/server/admin/moderation/orgs/owned-web-org"`) {
		t.Fatalf("owner delete page status=%d body=%s", response.Code, response.Body.String())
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

func TestModeratedPasswordResetRequiresReasonAndVerifiedEmail(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "reset-review-user", "reset-review@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+id+"/password-reset", strings.NewReader(`{"reason":"short"}`)), "id", id)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APISendModeratedUserPasswordReset(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reason status=%d body=%s", response.Code, response.Body.String())
	}
	request = withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+id+"/password-reset", strings.NewReader(`{"reason":"User requested support follow-up"}`)), "id", id)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.APISendModeratedUserPasswordReset(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "EMAIL_NOT_VERIFIED") {
		t.Fatalf("unverified email status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestConfigModerationUserDeleteClearsSiteData(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "delete-web-user", "delete-web@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/delete", strings.NewReader("confirm=delete-web-user&reason=valid+moderation+deletion+reason")), "id", id)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUserDelete(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("moderated delete status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestConfigModerationUserDisableRevokesSessions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "disable-user", "disable@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateUserSession(t.Context(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/disable", nil), "id", id)
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUserDisable(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/moderation/users/"+id || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("disable status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if _, err := auth.ValidateUserSession(t.Context(), sessionID); err == nil {
		t.Fatal("disabled session remained valid")
	}
}

func TestConfigModerationUserStatePagesRenderCSRFForms(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "confirm-user", "confirm@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	pages := []struct {
		action  string
		handler http.HandlerFunc
	}{
		{"disable", h.ConfigModerationUserDisablePage},
		{"enable", h.ConfigModerationUserEnablePage},
	}
	for _, page := range pages {
		t.Run(page.action, func(t *testing.T) {
			request := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+id+"/"+page.action, nil), "id", id)
			request.AddCookie(adminCookie)
			response := httptest.NewRecorder()
			page.handler(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `method="post"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
				t.Fatalf("moderation action page status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestModerationUserSessionRevokeAndRoleActions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "actions-user", "actions@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.userRoleService.Create(t.Context(), "reviewer", []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUserSession(t.Context(), user.ID, false); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	revoke := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/sessions/revoke", nil), "id", id)
	revoke.AddCookie(adminCookie)
	revokeResponse := httptest.NewRecorder()
	h.ConfigModerationUserSessionsRevoke(revokeResponse, revoke)
	if revokeResponse.Code != http.StatusSeeOther || revokeResponse.Header().Get("Location") != "/server/admin/moderation/users/"+id {
		t.Fatalf("session revoke status=%d location=%q", revokeResponse.Code, revokeResponse.Header().Get("Location"))
	}

	role := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/role", strings.NewReader("role=reviewer")), "id", id)
	role.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	role.AddCookie(adminCookie)
	roleResponse := httptest.NewRecorder()
	h.ConfigModerationUserRole(roleResponse, role)
	if roleResponse.Code != http.StatusSeeOther || roleResponse.Header().Get("Location") != "/server/admin/moderation/users/"+id {
		t.Fatalf("role assignment status=%d location=%q body=%s", roleResponse.Code, roleResponse.Header().Get("Location"), roleResponse.Body.String())
	}
	var assigned string
	if err := h.store.UsersDB.QueryRowContext(t.Context(), `SELECT r.name FROM users u JOIN server_roles r ON r.id=u.role_id WHERE u.id=?`, user.ID).Scan(&assigned); err != nil || assigned != "reviewer" {
		t.Fatalf("assigned role=%q err=%v", assigned, err)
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
		roleEvent = roleEvent || (event.Action == "user.role_changed" && strings.Contains(event.Details, "new_role=reviewer"))
	}
	if !revokedEvent || !roleEvent {
		t.Fatalf("moderation audit events missing: revoked=%t role=%t events=%+v", revokedEvent, roleEvent, events)
	}
}
