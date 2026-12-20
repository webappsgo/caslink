package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
)

func adminSelfFormRequest(method, path, username string, values url.Values, cookie *http.Cookie) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add("admin_username", username)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeCtx))
	request.AddCookie(cookie)
	return request
}

func adminSelfRequest(method, path, username string, token *service.TokenRecord) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add("admin_username", username)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeCtx))
	return r.WithContext(context.WithValue(r.Context(), BearerContextKey, token))
}

func TestAdminSelfProfileAPIIsOwnerScoped(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}

	t.Run("self profile", func(t *testing.T) {
		r := adminSelfRequest(http.MethodGet, "/api/v1/server/admin/steward/profile", "steward", token)
		w := httptest.NewRecorder()
		h.AdminSelfProfile(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
		}
		var response struct {
			OK   bool `json:"ok"`
			Data struct {
				Username string `json:"username"`
				Email    string `json:"email"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if !response.OK || response.Data.Username != "steward" || response.Data.Email != "admin@caslink.test" {
			t.Fatalf("unexpected profile response: %+v", response)
		}
	})

	t.Run("cannot read another admin profile", func(t *testing.T) {
		r := adminSelfRequest(http.MethodGet, "/api/v1/server/admin/other/profile", "other", token)
		w := httptest.NewRecorder()
		h.AdminSelfProfile(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
		}
	})
}

func TestAdminSelfProfileShowsLocalizedEmptyTokenInventory(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/profile?lang=fr", "steward", nil, cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminSelfProfile)).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("empty admin token inventory status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("fr", "admin.profile.no_tokens_title"),
		i18n.T("fr", "admin.profile.no_tokens_message"),
		`href="#admin-token-creation-form"`,
		i18n.T("fr", "admin.profile.create_token"),
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("French empty admin token inventory missing %q: %s", expected, body)
		}
	}
}

func TestAdminNotificationCenterClearNoJSAndAPI(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	if _, err := notifications.CreateAdminNotification(t.Context(), adminID, "info", "Clear me", "Owned notification", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := notifications.CreateAdminNotification(t.Context(), adminID+1000, "info", "Keep me", "Other owner's notification", ""); err != nil {
		t.Fatal(err)
	}
	readItem, err := notifications.CreateAdminNotification(t.Context(), adminID, "info", "Read me", "Owner-scoped read", "")
	if err != nil {
		t.Fatal(err)
	}
	readAPI := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/notifications/"+readItem.ID+"/read", "steward", &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	chi.RouteContext(readAPI.Context()).URLParams.Add("notification_id", readItem.ID)
	readResponse := httptest.NewRecorder()
	h.AdminSelfNotificationHistory(readResponse, readAPI)
	compact := compactJSONForTest(t, readResponse.Body.String())
	if readResponse.Code != http.StatusOK || !strings.Contains(compact, `"id":"`+readItem.ID+`"`) || !strings.Contains(compact, `"read":true`) {
		t.Fatalf("notification read POST status=%d body=%s", readResponse.Code, readResponse.Body.String())
	}
	adminItems, err := notifications.ListAdminNotifications(t.Context(), adminID, 10)
	if err != nil || len(adminItems) != 2 || !adminItems[0].Read && !adminItems[1].Read {
		t.Fatalf("admin notification read state=%+v err=%v", adminItems, err)
	}
	patchAPI := adminSelfRequest(http.MethodPatch, "/api/v1/server/admin/steward/notifications/"+readItem.ID, "steward", &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	patchResponse := httptest.NewRecorder()
	h.AdminSelfNotificationHistory(patchResponse, patchAPI)
	if patchResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("legacy notification PATCH status=%d, want %d", patchResponse.Code, http.StatusMethodNotAllowed)
	}
	page := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/notifications", "steward", nil, cookie)
	pageResponse := httptest.NewRecorder()
	h.AdminSelfNotificationHistory(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `<dialog open`) || !strings.Contains(pageResponse.Body.String(), `/server/admin/steward/notifications/clear`) {
		t.Fatalf("notification page status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	post := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/notifications/clear", "steward", url.Values{"action": {"clear_all"}}, cookie)
	postResponse := httptest.NewRecorder()
	h.AdminSelfNotificationHistory(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || !strings.Contains(postResponse.Header().Get("Location"), "/server/admin/steward/notifications") {
		t.Fatalf("clear POST status=%d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	other, err := notifications.ListAdminNotifications(t.Context(), adminID+1000, 10)
	if err != nil || len(other) != 1 || other[0].Title != "Keep me" {
		t.Fatalf("other admin notifications=%+v err=%v", other, err)
	}
	api := adminSelfRequest(http.MethodDelete, "/api/v1/server/admin/steward/notifications", "steward", &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	apiResponse := httptest.NewRecorder()
	h.AdminSelfNotificationHistory(apiResponse, api)
	if apiResponse.Code != http.StatusNoContent {
		t.Fatalf("API clear status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	owned, err := notifications.ListAdminNotifications(t.Context(), adminID, 10)
	if err != nil || len(owned) != 0 {
		t.Fatalf("API-cleared notifications=%d err=%v", len(owned), err)
	}
}

func TestAdminNotificationRetentionSettingsPersistAndApply(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	service := service.NewNotificationService(h.store)
	h.SetNotificationService(service)
	item, err := service.CreateAdminNotification(t.Context(), adminID, "info", "Older notice", "Retained after setting update", "")
	if err != nil {
		t.Fatalf("create retained notice: %v", err)
	}
	get := adminSelfFormRequest(http.MethodGet, "/server/admin/notifications", "steward", nil, cookie)
	getResponse := httptest.NewRecorder()
	h.ConfigNotifications(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="retention_days"`) || !strings.Contains(getResponse.Body.String(), "Notification retention (days)") || !strings.Contains(getResponse.Body.String(), `name="email_event_backup_failed" checked`) {
		t.Fatalf("settings GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `UPDATE admin_notifications SET created_at=? WHERE id=?`, time.Now().UTC().Add(-40*24*time.Hour).Unix(), item.ID); err != nil {
		t.Fatalf("age retained notice: %v", err)
	}
	post := adminSelfFormRequest(http.MethodPost, "/server/admin/notifications", "steward", url.Values{"retention_days": {"45"}, "email_event_backup_failed": {"on"}}, cookie)
	postResponse := httptest.NewRecorder()
	h.ConfigNotifications(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/server/admin/notifications?saved=1" {
		t.Fatalf("settings POST status=%d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	if h.cfg.Server.Notifications.RetentionDays != 45 || service.RetentionDays() != 45 {
		t.Fatalf("saved config retention=%d, service retention=%d", h.cfg.Server.Notifications.RetentionDays, service.RetentionDays())
	}
	if !h.cfg.Server.Notifications.Email.Events["backup_failed"] || h.cfg.Server.Notifications.Email.Events["update_available"] {
		t.Fatalf("saved email event defaults = %+v", h.cfg.Server.Notifications.Email.Events)
	}
	var savedOwner, savedCreated int64
	if err := h.store.UsersDB.QueryRowContext(t.Context(), `SELECT admin_id, created_at FROM admin_notifications WHERE id=?`, item.ID).Scan(&savedOwner, &savedCreated); err != nil {
		t.Fatalf("read aged notification before retention query: %v", err)
	}
	if savedOwner != adminID || savedCreated < time.Now().UTC().Add(-45*24*time.Hour).Unix() {
		t.Fatalf("aged notification owner=%d timestamp=%d admin=%d", savedOwner, savedCreated, adminID)
	}
	retained, err := service.ListAdminNotifications(t.Context(), adminID, 10)
	if err != nil || len(retained) != 1 || retained[0].ID != item.ID {
		t.Fatalf("updated retention returned %+v, err=%v", retained, err)
	}
	value, found, err := h.store.GetConfigValue("server.notifications.retention_days")
	if err != nil || !found || value != "45" {
		t.Fatalf("database config value=%q found=%v err=%v", value, found, err)
	}
	value, found, err = h.store.GetConfigValue("server.notifications.email.events.backup_failed")
	if err != nil || !found || value != "true" {
		t.Fatalf("backup email setting=%q found=%v err=%v", value, found, err)
	}
	data, err := os.ReadFile(h.configDir + "/server.yml")
	if err != nil || !strings.Contains(string(data), "retention_days: 45") || !strings.Contains(string(data), "backup_failed: true") {
		t.Fatalf("notifications drop-in=%q err=%v", data, err)
	}
}

func TestAdminSelfSecurityAPIReturnsKnownTOTPState(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	manager, err := securitykey.NewManager(t.TempDir(), []byte("admin-profile-pgp-key-test-secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate(t.Context(), "Steward <admin@caslink.test>"); err != nil {
		t.Fatal(err)
	}
	publicKey, err := manager.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	update := adminSelfRequest(http.MethodPatch, "/api/v1/server/admin/steward/profile/security", "steward", token)
	update.Body = io.NopCloser(strings.NewReader(`{"public_key":` + strconv.Quote(string(publicKey)) + `}`))
	update.Header.Set("Content-Type", "application/json")
	updateResponse := httptest.NewRecorder()
	h.AdminSelfSecurity(updateResponse, update)
	if updateResponse.Code != http.StatusOK {
		t.Fatalf("public key update status = %d, want %d: %s", updateResponse.Code, http.StatusOK, updateResponse.Body.String())
	}
	r := adminSelfRequest(http.MethodGet, "/api/v1/server/admin/steward/profile/security", "steward", token)
	w := httptest.NewRecorder()
	h.AdminSelfSecurity(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			TOTPEnabled       bool   `json:"totp_enabled"`
			SecurityPublicKey string `json:"security_public_key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !response.OK || response.Data.TOTPEnabled || response.Data.SecurityPublicKey != string(publicKey) {
		t.Fatalf("unexpected MFA response: %+v", response)
	}
}

func TestAdminSelfSessionsListMetadataAndRevokeOnlyOwnedSessions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	sessionID, err := auth.CreateSessionWithMetadata(t.Context(), id, "192.0.2.8", "Caslink browser test")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	list := adminSelfRequest(http.MethodGet, "/api/v1/server/admin/steward/profile/security/sessions", "steward", token)
	response := httptest.NewRecorder()
	h.AdminSelfSessions(response, list)
	if response.Code != http.StatusOK {
		t.Fatalf("list status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	var listBody struct {
		OK   bool `json:"ok"`
		Data struct {
			Sessions []adminSessionView `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listBody); err != nil {
		t.Fatalf("decode session list: %v", err)
	}
	if !listBody.OK || len(listBody.Data.Sessions) != 1 || listBody.Data.Sessions[0].ID != sessionID || listBody.Data.Sessions[0].IPAddress != "192.0.2.8" || listBody.Data.Sessions[0].UserAgent != "Caslink browser test" {
		t.Fatalf("session list omitted expected metadata: %+v", listBody)
	}
	currentSessionID, err := auth.CreateSessionWithMetadata(t.Context(), id, "192.0.2.9", "Current browser")
	if err != nil {
		t.Fatalf("create current session: %v", err)
	}
	current := adminSelfRequest(http.MethodDelete, "/api/v1/server/admin/steward/profile/security/sessions/"+currentSessionID, "steward", token)
	current.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: currentSessionID})
	chi.RouteContext(current.Context()).URLParams.Add("id", currentSessionID)
	response = httptest.NewRecorder()
	h.AdminSelfRevokeSession(response, current)
	if response.Code != http.StatusConflict {
		t.Fatalf("current-session revoke status = %d, want %d", response.Code, http.StatusConflict)
	}

	revoke := adminSelfRequest(http.MethodDelete, "/api/v1/server/admin/steward/profile/security/sessions/"+sessionID, "steward", token)
	routeCtx := chi.RouteContext(revoke.Context())
	routeCtx.URLParams.Add("id", sessionID)
	response = httptest.NewRecorder()
	h.AdminSelfRevokeSession(response, revoke)
	if response.Code != http.StatusOK || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("revoke status = %d headers=%v, want %d and Clear-Site-Data: %s", response.Code, response.Header(), http.StatusOK, response.Body.String())
	}
	remaining, err := auth.GetUserSessions(t.Context(), id, "admin")
	if err != nil || len(remaining) != 1 || remaining[0].ID != currentSessionID {
		t.Fatalf("remaining sessions = %+v, err=%v; want only the current session", remaining, err)
	}
}

func TestAdminSelfRecoveryKeysRequiresCurrentPasswordAndReplacesKeys(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	h.SetAdminTOTPServices(service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1), nil)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	secret, err := h.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	oldKeys, err := h.totpService.EnableTOTPFor("admin", id, secret)
	if err != nil {
		t.Fatalf("enable admin TOTP: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}

	bad := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/recovery-keys", "steward", token)
	bad.Body = io.NopCloser(strings.NewReader(`{"current_password":"wrong","totp_code":"000000"}`))
	bad.Header.Set("Content-Type", "application/json")
	badResponse := httptest.NewRecorder()
	h.AdminSelfRecoveryKeys(badResponse, bad)
	if badResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid password status = %d, want %d", badResponse.Code, http.StatusUnauthorized)
	}

	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	request := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/recovery-keys", "steward", token)
	request.Body = io.NopCloser(strings.NewReader(`{"current_password":"SuperSecret123!","totp_code":"` + code + `"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.AdminSelfRecoveryKeys(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Keys      []string `json:"recovery_keys"`
			ShownOnce bool     `json:"shown_once"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !result.OK || !result.Data.ShownOnce || len(result.Data.Keys) != 10 {
		t.Fatalf("unexpected recovery key response: %+v", result)
	}
	if err := h.totpService.UseRecoveryKeyFor("admin", id, oldKeys[0]); err == nil {
		t.Fatal("old recovery key remained valid")
	}
	if err := h.totpService.UseRecoveryKeyFor("admin", id, result.Data.Keys[0]); err != nil {
		t.Fatalf("new recovery key was not valid: %v", err)
	}
}

func TestAdminTOTPRequiresOneTimeRecoveryAcknowledgement(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	totp := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)
	h.SetAdminTOTPServices(totp, nil)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get admin ID: %v", err)
	}
	secret, err := totp.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	if err := totp.StorePendingTOTPFor("admin", id, secret); err != nil {
		t.Fatalf("store pending TOTP: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	verify := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/verify", "steward", token)
	verify.Body = io.NopCloser(strings.NewReader(`{"code":"` + code + `"}`))
	verify.Header.Set("Content-Type", "application/json")
	verified := httptest.NewRecorder()
	h.AdminTOTPVerify(verified, verify)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", verified.Code, verified.Body.String())
	}
	var response struct {
		Data struct {
			AcknowledgementID string `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &response); err != nil || response.Data.AcknowledgementID == "" {
		t.Fatalf("verify response missing acknowledgement ID: %+v err=%v", response, err)
	}
	var enabled bool
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, id).Scan(&enabled); err != nil || enabled {
		t.Fatalf("TOTP activated before acknowledgment: enabled=%t err=%v", enabled, err)
	}
	ack := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/recovery-keys/ack", "steward", token)
	ack.Body = io.NopCloser(strings.NewReader(`{"acknowledgement_id":"` + response.Data.AcknowledgementID + `","acknowledged":true}`))
	ack.Header.Set("Content-Type", "application/json")
	acknowledged := httptest.NewRecorder()
	h.AdminAcknowledgeRecoveryKeys(acknowledged, ack)
	if acknowledged.Code != http.StatusOK {
		t.Fatalf("acknowledgment status=%d body=%s", acknowledged.Code, acknowledged.Body.String())
	}
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, id).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("TOTP not activated after acknowledgment: enabled=%t err=%v", enabled, err)
	}
	invalidDisable := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/disable", "steward", token)
	invalidDisable.Body = io.NopCloser(strings.NewReader(`{"current_password":"SuperSecret123!","code":"` + computeTOTPCode(t, secret, time.Now().Unix()/30) + `"}`))
	invalidDisable.Header.Set("Content-Type", "application/json")
	invalidDisableResponse := httptest.NewRecorder()
	h.AdminTOTPDisable(invalidDisableResponse, invalidDisable)
	if invalidDisableResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("legacy disable code field status=%d, want %d: %s", invalidDisableResponse.Code, http.StatusUnprocessableEntity, invalidDisableResponse.Body.String())
	}
	disable := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/disable", "steward", token)
	disable.Body = io.NopCloser(strings.NewReader(`{"current_password":"SuperSecret123!","totp_code":"` + computeTOTPCode(t, secret, time.Now().Unix()/30) + `"}`))
	disable.Header.Set("Content-Type", "application/json")
	disabled := httptest.NewRecorder()
	h.AdminTOTPDisable(disabled, disable)
	if disabled.Code != http.StatusOK {
		t.Fatalf("TOTP disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, id).Scan(&enabled); err != nil || enabled {
		t.Fatalf("TOTP remained enabled after verified disable: enabled=%t err=%v", enabled, err)
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "admin.mfa_enabled")
	if actorType != "admin" || actorID == "" || !strings.Contains(details, "admin_username=steward") || !strings.Contains(details, "method=totp") {
		t.Fatalf("MFA enable audit event is incomplete: %q %q %s", actorType, actorID, details)
	}
	replay := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/recovery-keys/ack", "steward", token)
	replay.Body = io.NopCloser(strings.NewReader(`{"acknowledgement_id":"` + response.Data.AcknowledgementID + `","acknowledged":true}`))
	replay.Header.Set("Content-Type", "application/json")
	replayed := httptest.NewRecorder()
	h.AdminAcknowledgeRecoveryKeys(replayed, replay)
	if replayed.Code != http.StatusConflict {
		t.Fatalf("replayed acknowledgment status=%d body=%s", replayed.Code, replayed.Body.String())
	}
}

func TestAdminSelfProfileAPICanUpdateOwnUsername(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	r := adminSelfRequest(http.MethodPatch, "/api/v1/server/admin/steward/profile", "steward", token)
	r.Body = io.NopCloser(strings.NewReader(`{"username":"maintainer"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.AdminSelfProfile(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var response struct {
		Data struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.Username != "maintainer" {
		t.Fatalf("username = %q, want maintainer", response.Data.Username)
	}
}

func TestAdminSelfProfileUpdatesNotificationEmailWithPasswordOnCanonicalRoute(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	request := adminSelfRequest(http.MethodPatch, "/api/v1/server/admin/steward/profile", "steward", token)
	request.Body = io.NopCloser(strings.NewReader(`{"notification_email":"notify@caslink.test","current_password":"SuperSecret123!"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.AdminSelfProfile(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("profile update status=%d body=%s", response.Code, response.Body.String())
	}
	var stored string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT email FROM admin_notification_emails WHERE admin_id=?`, id).Scan(&stored); err != nil || stored != "notify@caslink.test" {
		t.Fatalf("notification email=%q err=%v", stored, err)
	}
	missingPassword := adminSelfRequest(http.MethodPatch, "/api/v1/server/admin/steward/profile", "steward", token)
	missingPassword.Body = io.NopCloser(strings.NewReader(`{"notification_email":"other@caslink.test"}`))
	missingPassword.Header.Set("Content-Type", "application/json")
	denied := httptest.NewRecorder()
	h.AdminSelfProfile(denied, missingPassword)
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("email change without password status=%d body=%s", denied.Code, denied.Body.String())
	}
}

func TestAdminSelfPasswordChangeRequiresCurrentPasswordAndUpdatesHash(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "admin", OwnerID: id}
	r := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/password", "steward", token)
	r.Body = io.NopCloser(strings.NewReader(`{"current_password":"SuperSecret123!","new_password":"NewSecret123!"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.AdminSelfPassword(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("password change status = %d headers=%v, want %d and Clear-Site-Data: %s", w.Code, w.Header(), http.StatusOK, w.Body.String())
	}
	if err := auth.VerifyAdminPassword(t.Context(), id, "NewSecret123!"); err != nil {
		t.Fatalf("new password was not accepted: %v", err)
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "admin.password_changed")
	if actorType != "admin" || actorID == "" || !strings.Contains(details, "admin_username=steward") || strings.Contains(details, "NewSecret123!") {
		t.Fatalf("password-change audit event is incomplete or includes a password: %q %q %s", actorType, actorID, details)
	}
}

func TestAdminSelfTokenRotationRevokesPreviousTokens(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	id, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatalf("get primary admin ID: %v", err)
	}
	tokens := service.NewTokenService(st)
	oldToken, err := tokens.CreateToken(t.Context(), id, "admin", "old", []string{"global"}, nil)
	if err != nil {
		t.Fatalf("create old token: %v", err)
	}
	r := adminSelfRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/token", "steward", &service.TokenRecord{OwnerType: "admin", OwnerID: id})
	r.Body = io.NopCloser(strings.NewReader(`{"current_password":"SuperSecret123!"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.AdminSelfToken(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusCreated, w.Body.String())
	}
	var response struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.Token == "" || response.Data.Token == oldToken {
		t.Fatalf("rotation returned invalid token %q", response.Data.Token)
	}
	if _, err := tokens.ValidateToken(t.Context(), oldToken); err == nil {
		t.Fatal("old token remained valid after rotation")
	}
	if _, err := tokens.ValidateToken(t.Context(), response.Data.Token); err != nil {
		t.Fatalf("new token is invalid: %v", err)
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "admin.token_regenerated")
	if actorType != "admin" || actorID == "" || !strings.Contains(details, "admin_username=steward") {
		t.Fatalf("token-rotation audit event is incomplete: %q %q %s", actorType, actorID, details)
	}
}

func TestAdminSelfTokenExistingAdoptsOwnedTokenWithoutEchoingIt(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tokens := service.NewTokenService(st)
	previous, err := tokens.CreateToken(t.Context(), adminID, "admin", "profile", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	existing, err := tokens.CreateToken(t.Context(), adminID, "admin", "automation", []string{"read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{
		"existing_token":   {existing},
		"current_password": {"SuperSecret123!"},
	}
	request := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/profile/token/existing", "steward", values, cookie)
	response := httptest.NewRecorder()
	h.AdminSelfTokenExisting(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/steward/profile?token_adopted=1" || strings.Contains(response.Body.String(), existing) {
		t.Fatalf("adoption status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := tokens.ValidateToken(t.Context(), previous); err == nil {
		t.Fatal("previous profile token remained valid")
	}
	record, err := tokens.ValidateToken(t.Context(), existing)
	if err != nil || record.Name != "profile" || record.Scope != "read" {
		t.Fatalf("adopted token record=%+v err=%v", record, err)
	}
	profilePage := httptest.NewRecorder()
	profileRequest := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/profile?token_adopted=1", "steward", nil, cookie)
	h.AdminSelfToken(profilePage, profileRequest)
	if profilePage.Code != http.StatusOK || !strings.Contains(profilePage.Body.String(), `aria-labelledby="admin-profile-flash-title"`) || !strings.Contains(profilePage.Body.String(), `role="status"`) || strings.Contains(profilePage.Body.String(), `class="empty-state"`) {
		t.Fatalf("profile adoption feedback missing or unstructured: status=%d body=%s", profilePage.Code, profilePage.Body.String())
	}
}

func TestAdminSelfPreferencesAndNotificationsWorkWithoutJavaScript(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	preferencesGet := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/preferences", "steward", nil, cookie)
	preferencesGetResponse := httptest.NewRecorder()
	h.AdminSelfPreferences(preferencesGetResponse, preferencesGet)
	if preferencesGetResponse.Code != http.StatusOK || !strings.Contains(preferencesGetResponse.Body.String(), `method="post"`) || !strings.Contains(preferencesGetResponse.Body.String(), `aria-labelledby="admin-appearance-settings-title"`) {
		t.Fatalf("preferences GET status=%d body=%s", preferencesGetResponse.Code, preferencesGetResponse.Body.String())
	}
	preferencesPost := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/preferences", "steward", url.Values{
		"theme": {"light"}, "font_size": {"large"}, "reduce_motion": {"on"}, "date_format": {"DD/MM/YYYY"}, "time_format": {"12h"},
	}, cookie)
	preferencesPostResponse := httptest.NewRecorder()
	h.AdminSelfPreferences(preferencesPostResponse, preferencesPost)
	if preferencesPostResponse.Code != http.StatusSeeOther || preferencesPostResponse.Header().Get("Location") != "/server/admin/steward/preferences?saved=1" {
		t.Fatalf("preferences POST status=%d location=%q", preferencesPostResponse.Code, preferencesPostResponse.Header().Get("Location"))
	}
	preferencesSaved := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/preferences?saved=1", "steward", nil, cookie)
	preferencesSavedResponse := httptest.NewRecorder()
	h.AdminSelfPreferences(preferencesSavedResponse, preferencesSaved)
	if preferencesSavedResponse.Code != http.StatusOK || !strings.Contains(preferencesSavedResponse.Body.String(), `aria-labelledby="admin-preferences-flash-title"`) || !strings.Contains(preferencesSavedResponse.Body.String(), `role="status"`) {
		t.Fatalf("preferences saved feedback missing or unstructured: status=%d body=%s", preferencesSavedResponse.Code, preferencesSavedResponse.Body.String())
	}

	notificationsGet := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/notifications", "steward", nil, cookie)
	notificationsGetResponse := httptest.NewRecorder()
	h.AdminSelfNotifications(notificationsGetResponse, notificationsGet)
	if notificationsGetResponse.Code != http.StatusOK || !strings.Contains(notificationsGetResponse.Body.String(), "SSL certificate renewal failed") || !strings.Contains(notificationsGetResponse.Body.String(), `aria-labelledby="admin-notification-preferences-title"`) {
		t.Fatalf("notifications GET status=%d body=%s", notificationsGetResponse.Code, notificationsGetResponse.Body.String())
	}
	notificationValues := url.Values{"webui.backup_complete": {"on"}}
	for _, key := range []string{"ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "update_available", "disk_low", "backup_failed", "scheduler_error", "scheduler_manual_run", "admin_login"} {
		notificationValues.Set("webui."+key, "on")
	}
	notificationsPost := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/notifications", "steward", notificationValues, cookie)
	notificationsPostResponse := httptest.NewRecorder()
	h.AdminSelfNotifications(notificationsPostResponse, notificationsPost)
	if notificationsPostResponse.Code != http.StatusSeeOther {
		t.Fatalf("notifications POST without SMTP status=%d body=%s", notificationsPostResponse.Code, notificationsPostResponse.Body.String())
	}

	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := service.NewAdminPreferenceService(st).Get(t.Context(), adminID)
	if err != nil {
		t.Fatalf("read preferences: %v", err)
	}
	if prefs.Theme != "light" || prefs.FontSize != "large" || !prefs.ReduceMotion || prefs.DateFormat != "DD/MM/YYYY" || prefs.TimeFormat != "12h" {
		t.Fatalf("preferences were not persisted: %+v", prefs)
	}
	if !prefs.Notifications.WebUI["backup_complete"] || !prefs.Notifications.WebUI["ssl_renewal_failed"] || !prefs.Notifications.Email["ssl_expiring"] {
		t.Fatalf("notification changes lost web or default email settings: %+v", prefs.Notifications)
	}
}

func TestAdminSelfEmailChangesRequirePasswordAndKeepHTMLOnPageRoute(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	pageRequest := adminSelfFormRequest(http.MethodGet, "/server/admin/steward/profile/email", "steward", nil, cookie)
	pageResponse := httptest.NewRecorder()
	h.AdminSelfEmail(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusSeeOther || pageResponse.Header().Get("Location") != "/server/admin/steward/profile" {
		t.Fatalf("HTML email route status=%d location=%q", pageResponse.Code, pageResponse.Header().Get("Location"))
	}

	wrongPassword := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/profile/email", "steward", url.Values{
		"kind": {"account"}, "email": {"new-account@caslink.test"}, "current_password": {"incorrect"},
	}, cookie)
	wrongPasswordResponse := httptest.NewRecorder()
	h.AdminSelfEmail(wrongPasswordResponse, wrongPassword)
	if wrongPasswordResponse.Code != http.StatusUnauthorized {
		t.Fatalf("account email without current password status=%d body=%s", wrongPasswordResponse.Code, wrongPasswordResponse.Body.String())
	}

	accountChange := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/profile/email", "steward", url.Values{
		"kind": {"account"}, "email": {"new-account@caslink.test"}, "current_password": {"SuperSecret123!"},
	}, cookie)
	accountResponse := httptest.NewRecorder()
	h.AdminSelfEmail(accountResponse, accountChange)
	if accountResponse.Code != http.StatusSeeOther {
		t.Fatalf("account email update status=%d body=%s", accountResponse.Code, accountResponse.Body.String())
	}
	admin, err := auth.GetAdminByID(t.Context(), adminID)
	if err != nil || admin.Email != "new-account@caslink.test" {
		t.Fatalf("account email = %q, err=%v", admin.Email, err)
	}

	notificationChange := adminSelfFormRequest(http.MethodPost, "/server/admin/steward/profile/email", "steward", url.Values{
		"kind": {"notification"}, "email": {"notify@caslink.test"},
	}, cookie)
	notificationResponse := httptest.NewRecorder()
	h.AdminSelfEmail(notificationResponse, notificationChange)
	if notificationResponse.Code != http.StatusSeeOther {
		t.Fatalf("notification email update status=%d body=%s", notificationResponse.Code, notificationResponse.Body.String())
	}

	apiRequest := adminSelfRequest(http.MethodGet, "/api/v1/server/admin/steward/profile/email", "steward", &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	apiResponse := httptest.NewRecorder()
	h.AdminSelfEmail(apiResponse, apiRequest)
	var emailResponse struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &emailResponse); err != nil {
		t.Fatalf("decode email settings: %v", err)
	}
	if emailResponse.Data["account_email"] != "new-account@caslink.test" || emailResponse.Data["notification_email"] != "notify@caslink.test" {
		t.Fatalf("email settings were not persisted: %+v", emailResponse.Data)
	}
}

func TestAdminEmailVerificationInvalidLinkIsLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/admin-email/verify?token=short&lang=fr", nil)
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.VerifyAdminEmail))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "auth.email_verification_invalid")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French invalid-email verification message %q missing: %s", want, response.Body.String())
	}
}

func TestVerifyAdminEmailConsumesTokenAndProtectsOneShotURL(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE admin_email_changes (admin_id INTEGER NOT NULL, kind TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(admin_id,kind))`); err != nil {
		t.Fatalf("create verification table: %v", err)
	}
	plainToken := strings.Repeat("a", 64)
	tokenHash := sha256.Sum256([]byte(plainToken))
	if _, err := st.UsersDB.Exec(`INSERT INTO admin_email_changes (admin_id,kind,token_hash,email,expires_at) VALUES (?,?,?,?,?)`, admin.ID, "account", hex.EncodeToString(tokenHash[:]), "verified@caslink.test", time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("insert verification token: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/server/auth/admin-email/verify?token="+plainToken, nil)
	response := httptest.NewRecorder()
	h.VerifyAdminEmail(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("verification status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("one-shot response headers are missing: %v", response.Header())
	}
	updated, err := auth.GetAdminByID(t.Context(), admin.ID)
	if err != nil || updated.Email != "verified@caslink.test" {
		t.Fatalf("verified email=%q err=%v", updated.Email, err)
	}

	replay := httptest.NewRecorder()
	h.VerifyAdminEmail(replay, request)
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed token status=%d, want %d", replay.Code, http.StatusBadRequest)
	}
}
