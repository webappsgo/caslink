package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	for _, forbidden := range []string{"retention_days", "database_error", "threshold_percent"} {
		if strings.Contains(getResponse.Body.String(), forbidden) {
			t.Fatalf("GET response contains noncanonical setting %q: %s", forbidden, getResponse.Body.String())
		}
	}
	var response struct {
		Data adminNotificationSettings `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	response.Data.DiskLowThreshold = 90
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
	if h.cfg.Notify.DiskLow.Threshold != 90 || !h.cfg.Server.Notifications.Email.Events[notificationEmailEvents[0].key] {
		t.Fatalf("runtime policy was not updated: %+v", h.cfg.Server.Notifications)
	}
	value, ok, err := st.GetConfigValue("notify.disk_low.threshold")
	if err != nil || !ok || value != "90" {
		t.Fatalf("persisted disk warning threshold = %q, %v, %v; want 90", value, ok, err)
	}
}

func TestAPIAdminNotificationsRejectsIncompleteAndUnknownSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, test := range []struct {
		body       string
		wantStatus int
	}{
		{body: `{"disk_low_threshold":85,"email_events":{}}`, wantStatus: http.StatusUnprocessableEntity},
		{body: `{"disk_low_threshold":85,"email_events":{},"extra":true}`, wantStatus: http.StatusBadRequest},
		{body: `{"disk_low_threshold":85,"email_events":{},"retention_days":30}`, wantStatus: http.StatusBadRequest},
		{body: `{"disk_low_threshold":`, wantStatus: http.StatusBadRequest},
		{body: `{"disk_low_threshold":101,"email_events":{}}`, wantStatus: http.StatusUnprocessableEntity},
	} {
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/notifications", bytes.NewBufferString(test.body))
		w := httptest.NewRecorder()
		h.APIAdminNotifications(w, r)
		if w.Code != test.wantStatus {
			t.Errorf("body %s status = %d, want %d", test.body, w.Code, test.wantStatus)
		}
	}
}

func TestAdminNotificationSettingsValidatesOperationalValues(t *testing.T) {
	settings := adminNotificationSettings{
		DiskLowThreshold: 85,
		EmailEvents:      make(map[string]bool, len(notificationEmailEvents)),
	}
	for _, event := range notificationEmailEvents {
		settings.EmailEvents[event.key] = true
	}
	if !validAdminNotificationSettings(settings) {
		t.Fatal("default operational notification settings were rejected")
	}
	invalidSettings := []adminNotificationSettings{settings, settings, settings}
	invalidSettings[0].DiskLowThreshold = -1
	invalidSettings[1].DiskLowThreshold = 101
	invalidSettings[2].EmailEvents["unknown"] = true
	for index, invalid := range invalidSettings {
		if validAdminNotificationSettings(invalid) {
			t.Errorf("invalid operational settings case %d was accepted", index)
		}
	}
}
