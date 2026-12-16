package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPIAdminNotificationsReadsAndUpdatesServerPolicy(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/notifications", nil)
	getResponse := httptest.NewRecorder()
	h.APIAdminNotifications(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", getResponse.Code, getResponse.Body.String())
	}
	var response struct {
		Data adminNotificationSettings `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	response.Data.RetentionDays = 42
	for _, event := range notificationEmailEvents {
		response.Data.EmailEvents[event.key] = false
	}
	response.Data.EmailEvents[notificationEmailEvents[0].key] = true
	body, err := json.Marshal(response.Data)
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/notifications", bytes.NewReader(body))
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	h.APIAdminNotifications(patchResponse, patch)
	if patchResponse.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d: %s", patchResponse.Code, patchResponse.Body.String())
	}
	if h.cfg.Server.Notifications.RetentionDays != 42 || !h.cfg.Server.Notifications.Email.Events[notificationEmailEvents[0].key] {
		t.Fatalf("runtime policy was not updated: %+v", h.cfg.Server.Notifications)
	}
	value, ok, err := st.GetConfigValue("server.notifications.retention_days")
	if err != nil || !ok || value != "42" {
		t.Fatalf("persisted retention = %q, %v, %v; want 42", value, ok, err)
	}
}

func TestAPIAdminNotificationsRejectsIncompleteAndUnknownSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, test := range []struct {
		body       string
		wantStatus int
	}{
		{body: `{"retention_days":30,"email_events":{}}`, wantStatus: http.StatusUnprocessableEntity},
		{body: `{"retention_days":30,"email_events":{},"extra":true}`, wantStatus: http.StatusBadRequest},
		{body: `{"retention_days":`, wantStatus: http.StatusBadRequest},
	} {
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/notifications", bytes.NewBufferString(test.body))
		w := httptest.NewRecorder()
		h.APIAdminNotifications(w, r)
		if w.Code != test.wantStatus {
			t.Errorf("body %s status = %d, want %d", test.body, w.Code, test.wantStatus)
		}
	}
}
