package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestNotificationWebActionsUseOwnerScopedRoutes(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetNotificationService(service.NewNotificationService(st))
	user := seedUser(t, auth, "notification-web-user", "notification-web@example.test")
	first, err := h.notificationService.CreateUserNotification(t.Context(), user.ID, "info", "First", "First message", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.notificationService.CreateUserNotification(t.Context(), user.ID, "info", "Second", "Second message", "")
	if err != nil {
		t.Fatal(err)
	}
	read := withChiParam(httptest.NewRequest(http.MethodPost, "/users/notifications/"+first.ID+"/read", nil), "notification_id", first.ID)
	readResponse := httptest.NewRecorder()
	h.MarkNotificationRead(readResponse, withUser(read, user))
	if readResponse.Code != http.StatusSeeOther {
		t.Fatalf("mark-read response = %d %s", readResponse.Code, readResponse.Body.String())
	}
	items, err := h.notificationService.ListUserNotifications(t.Context(), user.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.ID] = item.Read
	}
	if !seen[first.ID] || seen[second.ID] {
		t.Fatalf("read states = %#v", seen)
	}
	allResponse := httptest.NewRecorder()
	h.MarkAllNotificationsRead(allResponse, withUser(httptest.NewRequest(http.MethodPost, "/users/notifications/read-all", nil), user))
	if allResponse.Code != http.StatusSeeOther {
		t.Fatalf("mark-all response = %d %s", allResponse.Code, allResponse.Body.String())
	}
	if unread, err := h.notificationService.UserUnreadCount(t.Context(), user.ID); err != nil || unread != 0 {
		t.Fatalf("unread count = %d, err %v", unread, err)
	}
}
