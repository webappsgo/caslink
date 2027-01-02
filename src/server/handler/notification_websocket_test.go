package handler

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserNotificationWebSocketIsOwnerScopedAndProcessesActions(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	user := seedUser(t, auth, "socket-user", "socket-user@caslink.test")
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	first, err := notifications.CreateUserNotification(context.Background(), user.ID, "info", "Existing", "Existing unread item", "")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.UserNotificationWebSocket(w, withUser(r, user))
	}))
	defer httpServer.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(httpServer.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.ListenPort, err = strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http")
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": []string{httpServer.URL}})
	if err != nil {
		if response != nil {
			t.Fatalf("WebSocket handshake failed: %v (status %d)", err, response.StatusCode)
		}
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var firstMessage notificationSocketServerMessage
	if err := conn.ReadJSON(&firstMessage); err != nil {
		t.Fatal(err)
	}
	if firstMessage.Type != "unread_count" || firstMessage.Count == nil || *firstMessage.Count != 1 {
		t.Fatalf("initial WebSocket message=%+v", firstMessage)
	}
	if err := conn.WriteJSON(notificationSocketClientMessage{Type: "read", ID: first.ID}); err != nil {
		t.Fatal(err)
	}
	var readCount notificationSocketServerMessage
	if err := conn.ReadJSON(&readCount); err != nil {
		t.Fatal(err)
	}
	if readCount.Type != "unread_count" || readCount.Count == nil || *readCount.Count != 0 {
		t.Fatalf("read response=%+v", readCount)
	}
	created, err := notifications.CreateUserNotification(context.Background(), user.ID, "security", "New", "New unread item", "/users/profile")
	if err != nil {
		t.Fatal(err)
	}
	var pushed notificationSocketServerMessage
	if err := conn.ReadJSON(&pushed); err != nil {
		t.Fatal(err)
	}
	if pushed.Type != "notification" || pushed.ID != created.ID || pushed.Level != "security" || pushed.Body != "New unread item" || string(pushed.Link) != `"/users/profile"` {
		t.Fatalf("notification push=%+v", pushed)
	}
	var unread notificationSocketServerMessage
	if err := conn.ReadJSON(&unread); err != nil {
		t.Fatal(err)
	}
	if unread.Type != "unread_count" || unread.Count == nil || *unread.Count != 1 {
		t.Fatalf("updated unread count=%+v", unread)
	}
}

func TestUserNotificationWebSocketRejectsCrossOriginBeforeUpgrade(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	user := seedUser(t, auth, "socket-origin-user", "socket-origin@caslink.test")
	h.SetNotificationService(service.NewNotificationService(st))
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.UserNotificationWebSocket(w, withUser(r, user))
	}))
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http")
	_, response, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": []string{"https://attacker.example"}})
	if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin handshake err=%v response=%v", err, response)
	}
}

func TestNotificationSocketLinkKeepsEmptyLinkExplicit(t *testing.T) {
	link, err := notificationSocketLink("")
	if err != nil {
		t.Fatalf("encode empty notification link: %v", err)
	}
	if string(link) != "null" {
		t.Fatalf("empty notification link JSON = %q, want null", link)
	}
}

func TestAdminNotificationAPIWebSocketUsesTokenOwner(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "socket-admin", "SuperSecret123!", "socket-admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	if _, err := notifications.CreateAdminNotification(t.Context(), adminID, "warning", "Admin update", "Admin scoped body", ""); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("admin_username", "socket-admin")
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
		ctx = context.WithValue(ctx, BearerContextKey, &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
		h.APIAdminNotificationWebSocket(w, r.WithContext(ctx))
	}))
	defer server.Close()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		if response != nil {
			t.Fatalf("admin WebSocket handshake failed: %v (status %d)", err, response.StatusCode)
		}
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var message notificationSocketServerMessage
	if err := conn.ReadJSON(&message); err != nil {
		t.Fatal(err)
	}
	if message.Type != "unread_count" || message.Count == nil || *message.Count != 1 {
		t.Fatalf("admin initial WebSocket message=%+v", message)
	}
}
