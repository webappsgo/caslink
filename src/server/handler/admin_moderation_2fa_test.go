package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIDisableModeratedUserTOTPRequiresTypedUsernameAndDisablesMFA(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	seedAdminSession(t, h, auth)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatal(err)
	}
	user, err := auth.RegisterUser(t.Context(), "mfa-target", "mfa-target@caslink.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES('user',?,'encrypted-secret',1,'[]',1,0)`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO recovery_keys(id,user_id,key_hash) VALUES('target-key',?,'key-hash')`, strconv.FormatInt(user.ID, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUserSession(t.Context(), user.ID, false); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+id+"/2fa/disable", strings.NewReader(`{"confirm":true,"username":"mfa-target","reason":"identity checked out of band"}`))
	request = withChiParam(request, "id", id)
	request = request.WithContext(context.WithValue(request.Context(), BearerContextKey, &service.TokenRecord{OwnerID: admin.ID}))
	response := httptest.NewRecorder()
	h.APIDisableModeratedUserTOTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("Clear-Site-Data=%q", got)
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			MFAEnabled bool `json:"mfa_enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || body.Data.MFAEnabled {
		t.Fatalf("unexpected response: %+v", body)
	}
	for table, query := range map[string]string{
		"totp_secrets":  `SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=?`,
		"recovery_keys": `SELECT COUNT(*) FROM recovery_keys WHERE user_id=?`,
		"user_sessions": `SELECT COUNT(*) FROM user_sessions WHERE user_id=?`,
	} {
		var count int
		if err := st.UsersDB.QueryRowContext(t.Context(), query, user.ID).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s count=%d after disable, want 0", table, count)
		}
	}
	if !strings.Contains(response.Body.String(), `"mfa_enabled": false`) {
		t.Fatalf("response does not report mfa_enabled=false: %s", response.Body.String())
	}
}

func TestAPIDisableModeratedUserTOTPRejectsUsernameMismatch(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "mfa-target", "mfa-target@caslink.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES('user',?,'encrypted-secret',1,'[]',1,0)`, user.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+id+"/2fa/disable", strings.NewReader(`{"confirm":true,"username":"someone-else","reason":"identity checked out of band"}`))
	request = withChiParam(request, "id", id)
	response := httptest.NewRecorder()
	h.APIDisableModeratedUserTOTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("username mismatch status=%d body=%s, want 422", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "INVALID_CONFIRMATION") {
		t.Fatalf("username mismatch response lacks validation error: %s", response.Body.String())
	}
}

func TestModerationUserDetailRendersAndHandlesNoJSTOTPDisableForm(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	user, err := auth.RegisterUser(t.Context(), "mfa-target", "mfa-target@caslink.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES('user',?,'encrypted-secret',1,'[]',1,0)`, user.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	pageRequest := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/users/"+id, nil), "id", id)
	pageRequest.AddCookie(cookie)
	pageResponse := httptest.NewRecorder()
	h.ConfigModerationUserDetail(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("detail page status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, expected := range []string{"/server/admin/moderation/users/" + id + "/2fa/disable", "name=\"confirm\"", "name=\"reason\"", "mfa-target"} {
		if !strings.Contains(pageResponse.Body.String(), expected) {
			t.Errorf("detail page does not contain %q", expected)
		}
	}
	form := "csrf_token=test&confirm=mfa-target&reason=identity+checked+out+of+band"
	request := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/users/"+id+"/2fa/disable", strings.NewReader(form)), "id", id)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigModerationUserDisableTOTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "mfa_disabled=1") {
		t.Fatalf("disable status=%d Location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}
