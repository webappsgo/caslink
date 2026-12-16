package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPINotificationPreferencesReadAndPatch(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	user := seedUser(t, auth, "notify-api-prefs", "notify-api-prefs@caslink.test")
	token := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}

	get := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications/preferences", nil), token)
	getResponse := httptest.NewRecorder()
	h.APINotificationPreferences(getResponse, get)
	var initial struct {
		OK   bool                                `json:"ok"`
		Data service.UserNotificationPreferences `json:"data"`
	}
	if getResponse.Code != http.StatusOK || json.Unmarshal(getResponse.Body.Bytes(), &initial) != nil || !initial.OK || !initial.Data.WebUI["profile_updated"] {
		t.Fatalf("GET preferences status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}

	patch := withBearer(httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"webui":{"profile_updated":false,"api_token_created":true}}`)), token)
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	h.APINotificationPreferences(patchResponse, patch)
	var updated struct {
		OK   bool                                `json:"ok"`
		Data service.UserNotificationPreferences `json:"data"`
	}
	if patchResponse.Code != http.StatusOK || json.Unmarshal(patchResponse.Body.Bytes(), &updated) != nil || !updated.OK || updated.Data.WebUI["profile_updated"] || !updated.Data.WebUI["api_token_created"] || !updated.Data.WebUI["api_token_revoked"] {
		t.Fatalf("PATCH preferences status=%d body=%s", patchResponse.Code, patchResponse.Body.String())
	}

	persisted, err := notifications.UserPreferences(context.Background(), user.ID)
	if err != nil || persisted.WebUI["profile_updated"] || !persisted.WebUI["api_token_created"] || !persisted.WebUI["api_token_revoked"] {
		t.Fatalf("persisted preferences=%+v err=%v", persisted, err)
	}
}

func TestAPINotificationPreferencesRejectsUnknownEventAndWrongTokenOwner(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetNotificationService(service.NewNotificationService(st))
	user := seedUser(t, auth, "notify-api-invalid", "notify-api-invalid@caslink.test")
	request := withBearer(httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"webui":{"unknown_event":true}}`)), &service.TokenRecord{OwnerType: "user", OwnerID: user.ID})
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APINotificationPreferences(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown event status=%d body=%s", response.Code, response.Body.String())
	}

	wrongOwner := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications/preferences", nil), &service.TokenRecord{OwnerType: "admin", OwnerID: 1})
	wrongResponse := httptest.NewRecorder()
	h.APINotificationPreferences(wrongResponse, wrongOwner)
	if wrongResponse.Code != http.StatusUnauthorized {
		t.Fatalf("admin token status=%d body=%s", wrongResponse.Code, wrongResponse.Body.String())
	}
}
