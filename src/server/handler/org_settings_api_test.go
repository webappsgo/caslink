package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestAPIOrgSettingsAndTokenDetailsRequireManagementAccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "org-settings-owner", "org-settings-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Settings Org", "settings-org")
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	requestSettings := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/settings-org/settings", nil)
	requestSettings = withChiURLParam(requestSettings, "slug", org.Slug)
	requestSettings = withUser(requestSettings, owner)
	settingsResponse := httptest.NewRecorder()
	h.APIOrgSettings(settingsResponse, requestSettings)
	if settingsResponse.Code != http.StatusOK || !strings.Contains(settingsResponse.Body.String(), "settings-org") {
		t.Fatalf("GET org settings status/body = %d %s", settingsResponse.Code, settingsResponse.Body.String())
	}
	if _, _, err := authService.CreateUserSessionWithMetadata(context.Background(), owner.ID, false, "192.0.2.55", "Browser/1"); err != nil {
		t.Fatalf("create member session: %v", err)
	}
	requestSessions := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/settings-org/security/sessions", nil)
	requestSessions = withChiURLParam(requestSessions, "slug", org.Slug)
	requestSessions = withUser(requestSessions, owner)
	sessionsResponse := httptest.NewRecorder()
	h.APIOrgSessions(sessionsResponse, requestSessions)
	if sessionsResponse.Code != http.StatusOK || !strings.Contains(sessionsResponse.Body.String(), "192.0.2.55") {
		t.Fatalf("GET org sessions status/body = %d %s", sessionsResponse.Code, sessionsResponse.Body.String())
	}
	var listed struct {
		Data []struct {
			SessionID string `json:"session_id"`
		} `json:"data"`
		Pagination struct {
			Page       int `json:"page"`
			PerPage    int `json:"per_page"`
			Total      int `json:"total"`
			TotalPages int `json:"total_pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(sessionsResponse.Body.Bytes(), &listed); err != nil || len(listed.Data) != 1 || listed.Pagination.Total != 1 || listed.Pagination.PerPage != 25 {
		t.Fatalf("decode paginated organization sessions: sessions=%d pagination=%+v err=%v body=%s", len(listed.Data), listed.Pagination, err, sessionsResponse.Body.String())
	}
	sessionID := listed.Data[0].SessionID
	if len(sessionID) != 24 {
		t.Fatalf("organization session handle length=%d, want opaque 24-character handle", len(sessionID))
	}
	deleteSession := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/settings-org/security/sessions/"+sessionID, nil)
	deleteSession = withChiURLParam(deleteSession, "slug", org.Slug)
	deleteSession = withChiURLParam(deleteSession, "session_id", sessionID)
	deleteSession = withUser(deleteSession, owner)
	deleteResponse := httptest.NewRecorder()
	h.APIRevokeOrgSession(deleteResponse, deleteSession)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("DELETE org session status/body = %d %s", deleteResponse.Code, deleteResponse.Body.String())
	}

	token, plaintext, err := orgService.CreateOrgToken(context.Background(), org.ID, owner.ID, "automation", []string{"read"})
	if err != nil {
		t.Fatalf("create organization token: %v", err)
	}
	requestToken := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/settings-org/tokens/"+strconv.FormatInt(token.ID, 10), nil)
	requestToken = withChiURLParam(requestToken, "slug", org.Slug)
	requestToken = withChiURLParam(requestToken, "tokenID", strconv.FormatInt(token.ID, 10))
	requestToken = withUser(requestToken, owner)
	tokenResponse := httptest.NewRecorder()
	h.APIGetOrgToken(tokenResponse, requestToken)
	if tokenResponse.Code != http.StatusOK || strings.Contains(tokenResponse.Body.String(), plaintext) {
		t.Fatalf("GET org token details leaked or failed: %d %s", tokenResponse.Code, tokenResponse.Body.String())
	}
}
