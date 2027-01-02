package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

const notificationWebSocketFrameLimit = 64 * 1024

var notificationWebSocketUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
}

type notificationSocketKey struct {
	kind string
	id   int64
}

type notificationSocketRegistry struct {
	mu          sync.Mutex
	connections map[notificationSocketKey][]*websocket.Conn
}

func (r *notificationSocketRegistry) add(key notificationSocketKey, conn *websocket.Conn) func() {
	r.mu.Lock()
	if r.connections == nil {
		r.connections = make(map[notificationSocketKey][]*websocket.Conn)
	}
	connections := r.connections[key]
	var oldest *websocket.Conn
	if len(connections) >= 5 {
		oldest = connections[0]
		connections = connections[1:]
	}
	connections = append(connections, conn)
	r.connections[key] = connections
	r.mu.Unlock()
	if oldest != nil {
		_ = oldest.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1013, "connection limit"), time.Now().Add(time.Second))
		_ = oldest.Close()
	}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		current := r.connections[key]
		for i, candidate := range current {
			if candidate == conn {
				current = append(current[:i], current[i+1:]...)
				break
			}
		}
		if len(current) == 0 {
			delete(r.connections, key)
		} else {
			r.connections[key] = current
		}
	}
}

type notificationSocketClientMessage struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

type notificationSocketServerMessage struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	Level     string          `json:"level,omitempty"`
	Title     string          `json:"title,omitempty"`
	Body      string          `json:"body,omitempty"`
	Link      json.RawMessage `json:"link,omitempty"`
	CreatedAt *time.Time      `json:"created_at,omitempty"`
	Count     *int64          `json:"count,omitempty"`
}

func (h *UserHandler) UserNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	h.serveNotificationWebSocket(w, r, "user", user.ID, false)
}

func (h *UserHandler) APIUserNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || !strings.EqualFold(record.OwnerType, "user") || record.OwnerID <= 0 {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.user_bearer_required"))
		return
	}
	h.serveNotificationWebSocket(w, r, "user", record.OwnerID, true)
}

func (h *AdminHandler) AdminNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	h.socketHandler().serveNotificationWebSocket(w, r, "admin", admin.ID, false)
}

func (h *AdminHandler) APIAdminNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	h.socketHandler().serveNotificationWebSocket(w, r, "admin", admin.ID, true)
}

func (h *AdminHandler) socketHandler() *UserHandler {
	return &UserHandler{notificationService: h.notificationService, notificationSockets: h.notificationSockets}
}

func (h *UserHandler) serveNotificationWebSocket(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, apiRequest bool) {
	if ownerID <= 0 || h.notificationService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if !apiRequest && !config.IsOwnOrigin(r, h.cfg, r.Header.Get("Origin")) {
		http.Error(w, i18n.Tr(r, "notifications.websocket_origin_mismatch"), http.StatusForbidden)
		return
	}
	upgrader := notificationWebSocketUpgrader
	if apiRequest {
		upgrader.CheckOrigin = func(*http.Request) bool { return true }
	} else {
		upgrader.CheckOrigin = func(request *http.Request) bool {
			return config.IsOwnOrigin(request, h.cfg, request.Header.Get("Origin"))
		}
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	conn.SetReadLimit(notificationWebSocketFrameLimit)
	remove := h.notificationSockets.add(notificationSocketKey{kind: ownerType, id: ownerID}, conn)
	defer remove()
	h.runNotificationWebSocket(conn, ownerType, ownerID)
}

func (h *UserHandler) runNotificationWebSocket(conn *websocket.Conn, ownerType string, ownerID int64) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var lastPong atomic.Int64
	lastPong.Store(time.Now().Unix())
	clientMessages := make(chan notificationSocketClientMessage, 1)
	readErrors := make(chan error, 1)
	go func() {
		for {
			messageType, body, err := conn.ReadMessage()
			if err != nil {
				readErrors <- err
				return
			}
			if len(body) > notificationWebSocketFrameLimit {
				readErrors <- errors.New("notification WebSocket frame too large")
				return
			}
			if messageType != websocket.TextMessage {
				readErrors <- errors.New("notification WebSocket accepts text frames only")
				return
			}
			var message notificationSocketClientMessage
			decoder := json.NewDecoder(strings.NewReader(string(body)))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&message); err != nil {
				readErrors <- err
				return
			}
			var trailing any
			if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
				readErrors <- errors.New("notification WebSocket frame contains trailing data")
				return
			}
			if message.Type == "pong" {
				if message.ID != "" {
					readErrors <- errors.New("notification WebSocket pong has unexpected fields")
					return
				}
				lastPong.Store(time.Now().Unix())
				continue
			}
			select {
			case clientMessages <- message:
			case <-ctx.Done():
				return
			}
		}
	}()
	if err := h.writeNotificationUnreadCount(conn, ownerType, ownerID); err != nil {
		return
	}
	initial, err := h.listSocketNotifications(ctx, ownerType, ownerID)
	if err != nil {
		return
	}
	seen := make(map[string]struct{}, len(initial))
	for _, item := range initial {
		seen[item.ID] = struct{}{}
	}
	pollTicker := time.NewTicker(time.Second)
	defer pollTicker.Stop()
	pingTicker := time.NewTicker(25 * time.Second)
	defer pingTicker.Stop()
	for {
		select {
		case readErr := <-readErrors:
			if readErr != nil {
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "invalid client frame"), time.Now().Add(time.Second))
			}
			return
		case message := <-clientMessages:
			if err := h.applyNotificationSocketMessage(ctx, ownerType, ownerID, message); err != nil {
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "invalid client frame"), time.Now().Add(time.Second))
				return
			}
			if err := h.writeNotificationUnreadCount(conn, ownerType, ownerID); err != nil {
				return
			}
		case <-pollTicker.C:
			if time.Since(time.Unix(lastPong.Load(), 0)) >= 60*time.Second {
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "pong timeout"), time.Now().Add(time.Second))
				return
			}
			items, err := h.listSocketNotifications(ctx, ownerType, ownerID)
			if err != nil {
				return
			}
			for i := len(items) - 1; i >= 0; i-- {
				item := items[i]
				if _, ok := seen[item.ID]; ok {
					continue
				}
				seen[item.ID] = struct{}{}
				link, err := notificationSocketLink(item.Link)
				if err != nil {
					return
				}
				if err := writeNotificationSocketJSON(conn, notificationSocketServerMessage{Type: "notification", ID: item.ID, Level: item.Type, Title: item.Title, Body: item.Message, Link: link, CreatedAt: &item.CreatedAt}); err != nil {
					return
				}
			}
			if err := h.writeNotificationUnreadCount(conn, ownerType, ownerID); err != nil {
				return
			}
		case <-pingTicker.C:
			if time.Since(time.Unix(lastPong.Load(), 0)) >= 60*time.Second {
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "pong timeout"), time.Now().Add(time.Second))
				return
			}
			if err := writeNotificationSocketJSON(conn, notificationSocketServerMessage{Type: "ping"}); err != nil {
				return
			}
		}
	}
}

func notificationSocketLink(link string) (json.RawMessage, error) {
	if link == "" {
		return json.RawMessage("null"), nil
	}
	encoded, err := json.Marshal(link)
	return json.RawMessage(encoded), err
}

func (h *UserHandler) listSocketNotifications(ctx context.Context, ownerType string, ownerID int64) ([]service.Notification, error) {
	if ownerType == "user" {
		return h.notificationService.ListUserNotifications(ctx, ownerID, service.NotificationMaxList)
	}
	return h.notificationService.ListAdminNotifications(ctx, ownerID, service.NotificationMaxList)
}

func (h *UserHandler) writeNotificationUnreadCount(conn *websocket.Conn, ownerType string, ownerID int64) error {
	var count int64
	var err error
	if ownerType == "user" {
		count, err = h.notificationService.UserUnreadCount(context.Background(), ownerID)
	} else {
		count, err = h.notificationService.AdminUnreadCount(context.Background(), ownerID)
	}
	if err != nil {
		return err
	}
	return writeNotificationSocketJSON(conn, notificationSocketServerMessage{Type: "unread_count", Count: &count})
}

func (h *UserHandler) applyNotificationSocketMessage(ctx context.Context, ownerType string, ownerID int64, message notificationSocketClientMessage) error {
	switch message.Type {
	case "read":
		if message.ID == "" {
			return errors.New("notification ID is required")
		}
		if ownerType == "user" {
			return h.notificationService.MarkUserRead(ctx, ownerID, message.ID)
		}
		return h.notificationService.MarkAdminRead(ctx, ownerID, message.ID)
	case "read_all":
		if message.ID != "" {
			return errors.New("read_all does not accept an ID")
		}
		if ownerType == "user" {
			_, err := h.notificationService.MarkAllUserRead(ctx, ownerID)
			return err
		}
		_, err := h.notificationService.MarkAllAdminRead(ctx, ownerID)
		return err
	default:
		return errors.New("unknown notification WebSocket message")
	}
}

func writeNotificationSocketJSON(conn *websocket.Conn, message notificationSocketServerMessage) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteJSON(message)
}
