package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIAdminInviteListAndRevokeAreCreatorScoped(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	_, ownInvite, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration, CreatedBy: 42})
	if err != nil {
		t.Fatalf("create caller invite: %v", err)
	}
	_, otherInvite, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration, CreatedBy: 43})
	if err != nil {
		t.Fatalf("create other invite: %v", err)
	}
	withActor := func(request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 42}))
	}
	list := httptest.NewRecorder()
	h.APIAdminInvites(list, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/admins/invites", nil)))
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", list.Code, list.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || len(response.Data) != 1 || response.Data[0].ID != ownInvite.ID || response.Data[0].Status != "active" || strings.Contains(list.Body.String(), "token_hash") {
		t.Fatalf("caller invite list exposed an unexpected record: %s", list.Body.String())
	}
	revoke := func(id int64) *httptest.ResponseRecorder {
		request := withActor(withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/admins/invites/", nil), "id", strconv.FormatInt(id, 10)))
		response := httptest.NewRecorder()
		h.APIRevokeAdminInvite(response, request)
		return response
	}
	if response := revoke(otherInvite.ID); response.Code != http.StatusNotFound {
		t.Fatalf("foreign invite revoke status = %d, want 404", response.Code)
	}
	if response := revoke(ownInvite.ID); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "revoked") {
		t.Fatalf("own invite revoke status = %d, body=%s", response.Code, response.Body.String())
	}
}

func TestAPICreateAdminInviteReturnsSingleShareURL(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Users.Registration.InviteExpiration = "1h"
	h.cfg.Server.Mode = "development"
	h.cfg.Server.Domains = []string{"caslink.test"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/admins/invite", strings.NewReader(`{"expires_at":null,"max_uses":0}`))
	request = request.WithContext(context.WithValue(request.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 42}))
	request.Host = "caslink.test"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateAdminInvite(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status = %d", response.Code)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("one-time invite URL cache policy = %q", response.Header().Get("Cache-Control"))
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			ID        string     `json:"id"`
			URL       string     `json:"url"`
			ExpiresAt *time.Time `json:"expires_at"`
			MaxUses   int        `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(envelope.Data.URL)
	if err != nil {
		t.Fatalf("parse invite URL: %v", err)
	}
	token := strings.TrimPrefix(parsed.Path, "/server/auth/invite/server/")
	if !envelope.OK || envelope.Data.ID == "" || parsed.Host != "caslink.test" || token == "" || envelope.Data.MaxUses != 0 {
		t.Fatalf("unexpected invite creation fields: ok=%t id_present=%t host=%q token_present=%t max_uses=%d", envelope.OK, envelope.Data.ID != "", parsed.Host, token != "", envelope.Data.MaxUses)
	}
	invite, err := h.inviteService.ValidateInvite(t.Context(), token, service.InviteKindAdminRegistration)
	if err != nil || invite.MaxUses != 0 || invite.HasExpiry || envelope.Data.ExpiresAt != nil {
		t.Fatalf("unlimited admin invite = %+v, err %v", invite, err)
	}
}

func TestAPICreateAdminInviteRejectsInvalidMaxUses(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/admins/invite?lang=fr", strings.NewReader(`{"expires_at":null,"max_uses":101}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APICreateAdminInvite)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid max_uses status = %d, want 400: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("invalid max_uses error is not localized: %s", response.Body.String())
	}
}

func TestAPICreateUserInviteBindsUsernameAndReturnsCodeOnce(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Users.Registration.InviteExpiration = "1h"
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{{Name: "user", Permissions: []string{"read"}}, {Name: "reviewer", Permissions: []string{"read", "moderate"}}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users/invites", strings.NewReader(`{"username":"apiuser","expires_at":null,"role":"reviewer"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateUserInvite(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("one-time invite response cache policy = %q", response.Header().Get("Cache-Control"))
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Code     string `json:"code"`
			Username string `json:"username"`
			Role     string `json:"role"`
			MaxUses  int    `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Code == "" || envelope.Data.Username != "apiuser" || envelope.Data.Role != "reviewer" || envelope.Data.MaxUses != 1 {
		t.Fatalf("unexpected create response: %+v", envelope)
	}
	invite, err := h.inviteService.ValidateInvite(t.Context(), envelope.Data.Code, service.InviteKindUserRegistration)
	if err != nil || invite.Username != "apiuser" || invite.Role != "reviewer" || invite.MaxUses != 1 {
		t.Fatalf("persisted invite = %+v, err %v", invite, err)
	}
	if remaining := time.Until(invite.ExpiresAt); remaining < 59*time.Minute || remaining > time.Hour {
		t.Errorf("configured user invite lifetime remaining = %s, want at most 1h and close to it", remaining)
	}
}

func TestAPIUserInvitesListGetAndRevoke(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	_, active, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{
		Kind:     service.InviteKindUserRegistration,
		Username: "invite-list-user",
		Role:     "user",
	})
	if err != nil {
		t.Fatalf("create user invite: %v", err)
	}
	_, revoked, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindUserRegistration, Username: "revoked-user", Role: "user"})
	if err != nil {
		t.Fatalf("create revoked user invite: %v", err)
	}
	if err := h.inviteService.RevokeInvite(t.Context(), revoked.ID); err != nil {
		t.Fatalf("revoke user invite: %v", err)
	}
	expiredAt := time.Now().Add(-time.Hour)
	_, expired, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindUserRegistration, Username: "expired-user", Role: "user"})
	if err != nil {
		t.Fatalf("create expired user invite: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `UPDATE invites SET expires_at=? WHERE id=?`, expiredAt.Unix(), expired.ID); err != nil {
		t.Fatalf("expire user invite: %v", err)
	}
	_, used, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindUserRegistration, Username: "used-user", Role: "user"})
	if err != nil {
		t.Fatalf("create used user invite: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `UPDATE invites SET use_count=1, used_at=? WHERE id=?`, time.Now().Unix(), used.ID); err != nil {
		t.Fatalf("mark user invite used: %v", err)
	}
	_, adminInvite, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration})
	if err != nil {
		t.Fatalf("create admin invite: %v", err)
	}

	listResponse := httptest.NewRecorder()
	h.APIUserInvites(listResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/users/invites", nil))
	if listResponse.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listResponse.Code, listResponse.Body.String())
	}
	var listed struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID       int64  `json:"id"`
			Status   string `json:"status"`
			Username string `json:"username"`
			Role     string `json:"role"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	statuses := make(map[int64]string, len(listed.Data))
	for _, item := range listed.Data {
		statuses[item.ID] = item.Status
	}
	if !listed.OK || len(listed.Data) != 4 || statuses[active.ID] != "active" || statuses[revoked.ID] != "revoked" || statuses[expired.ID] != "expired" || statuses[used.ID] != "used" {
		t.Fatalf("unexpected list response: %+v", listed)
	}
	for _, item := range listed.Data {
		if item.ID == active.ID && (item.Username != active.Username || item.Role != active.Role) {
			t.Fatalf("listed invite = %+v, want username %q and role %q", item, active.Username, active.Role)
		}
	}

	get := func(id string) *httptest.ResponseRecorder {
		request := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/users/invites/"+id, nil), "id", id)
		response := httptest.NewRecorder()
		h.APIGetUserInvite(response, request)
		return response
	}
	activeID := strconv.FormatInt(active.ID, 10)
	getResponse := get(activeID)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("get status = %d, body=%s", getResponse.Code, getResponse.Body.String())
	}
	var details struct {
		OK   bool `json:"ok"`
		Data struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &details); err != nil || !details.OK || details.Data.Username != active.Username {
		t.Fatalf("get user invite details = %+v, decode error %v", details, err)
	}
	wrongKindResponse := get(strconv.FormatInt(adminInvite.ID, 10))
	if wrongKindResponse.Code != http.StatusNotFound {
		t.Fatalf("other invite kind status = %d, want 404", wrongKindResponse.Code)
	}
	invalidResponse := get("not-a-number")
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid ID status = %d, want 400", invalidResponse.Code)
	}

	deleteRequest := withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/users/invites/"+activeID, nil), "id", activeID)
	deleteResponse := httptest.NewRecorder()
	h.APIRevokeUserInvite(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body=%s", deleteResponse.Code, deleteResponse.Body.String())
	}
	deletedResponse := get(activeID)
	var deleted struct {
		OK   bool `json:"ok"`
		Data struct {
			Status  string `json:"status"`
			Revoked bool   `json:"revoked"`
		} `json:"data"`
	}
	if deletedResponse.Code != http.StatusOK || json.Unmarshal(deletedResponse.Body.Bytes(), &deleted) != nil || !deleted.OK || !deleted.Data.Revoked || deleted.Data.Status != "revoked" {
		t.Fatalf("get revoked invite status = %d, body=%s", deletedResponse.Code, deletedResponse.Body.String())
	}
}
