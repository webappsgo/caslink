package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

var (
	ErrNotificationInvalid   = errors.New("notification is invalid")
	ErrNotificationNotFound  = errors.New("notification not found")
	ErrNotificationPrincipal = errors.New("notification principal is invalid")
)

const (
	NotificationRetention = 30 * 24 * time.Hour
	NotificationMaxStored = 100
	NotificationMaxList   = 100
)

// Notification is a safe, persistent WebUI notification for one account.
type Notification struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Link      string    `json:"link,omitempty"`
	Read      bool      `json:"read"`
	CreatedAt time.Time `json:"created_at"`
}

// UserNotificationPreferences stores only optional event preferences; required
// security events are always enabled and never persisted.
type UserNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

func defaultUserNotificationPreferences() UserNotificationPreferences {
	return UserNotificationPreferences{
		WebUI: map[string]bool{"profile_updated": true, "api_token_created": true, "api_token_revoked": true},
		Email: map[string]bool{},
	}
}

func (s *NotificationService) UserPreferences(ctx context.Context, userID int64) (UserNotificationPreferences, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil || userID <= 0 {
		return UserNotificationPreferences{}, ErrNotificationPrincipal
	}
	var raw string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, "SELECT preferences FROM user_preferences WHERE user_id=?", userID).Scan(&raw)
	cancelQuery()
	if err == sql.ErrNoRows {
		return defaultUserNotificationPreferences(), nil
	}
	if err != nil {
		return UserNotificationPreferences{}, err
	}
	var document struct {
		Notifications UserNotificationPreferences `json:"notifications"`
	}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		return UserNotificationPreferences{}, err
	}
	defaults := defaultUserNotificationPreferences()
	for event, enabled := range document.Notifications.WebUI {
		if _, ok := defaults.WebUI[event]; ok {
			defaults.WebUI[event] = enabled
		}
	}
	for event, enabled := range document.Notifications.Email {
		if _, ok := defaults.Email[event]; ok {
			defaults.Email[event] = enabled
		}
	}
	return defaults, nil
}

func (s *NotificationService) SaveUserPreferences(ctx context.Context, userID int64, prefs UserNotificationPreferences) error {
	if s == nil || s.store == nil || s.store.UsersDB == nil || userID <= 0 {
		return ErrNotificationPrincipal
	}
	defaults := defaultUserNotificationPreferences()
	for event, enabled := range prefs.WebUI {
		if _, ok := defaults.WebUI[event]; ok {
			defaults.WebUI[event] = enabled
		}
	}
	for event, enabled := range prefs.Email {
		if _, ok := defaults.Email[event]; ok {
			defaults.Email[event] = enabled
		}
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT preferences FROM user_preferences WHERE user_id=?`, userID).Scan(&raw)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		document := make(map[string]json.RawMessage)
		if err == nil && strings.TrimSpace(raw) != "" {
			if err := json.Unmarshal([]byte(raw), &document); err != nil {
				return fmt.Errorf("decode user preferences: %w", err)
			}
		}
		notifications, err := json.Marshal(defaults)
		if err != nil {
			return err
		}
		document["notifications"] = notifications
		data, err := json.Marshal(document)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO user_preferences (user_id,preferences,updated_at) VALUES (?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET preferences=excluded.preferences,updated_at=CURRENT_TIMESTAMP`, userID, string(data))
		return err
	})
}

// NotificationService persists independently scoped regular-user and admin
// notification centers in the shared users database.
type NotificationService struct {
	store *store.Store
}

func NewNotificationService(st *store.Store) *NotificationService {
	return &NotificationService{store: st}
}

func (s *NotificationService) retentionPeriod() time.Duration {
	return NotificationRetention
}

func (s *NotificationService) CreateUserNotification(ctx context.Context, userID int64, kind, title, message, link string) (Notification, error) {
	if userID <= 0 {
		return Notification{}, ErrNotificationPrincipal
	}
	return s.create(ctx, "user", userID, kind, title, message, link)
}

// CreateUserEventNotification persists an optional event only when its WebUI
// channel is enabled for that user.
func (s *NotificationService) CreateUserEventNotification(ctx context.Context, userID int64, event, title, message, link string) (Notification, error) {
	if userID <= 0 {
		return Notification{}, ErrNotificationPrincipal
	}
	if event != "profile_updated" && event != "api_token_created" && event != "api_token_revoked" {
		return Notification{}, ErrNotificationInvalid
	}
	prefs, err := s.UserPreferences(ctx, userID)
	if err != nil {
		return Notification{}, err
	}
	if !prefs.WebUI[event] {
		return Notification{}, nil
	}
	return s.CreateUserNotification(ctx, userID, "info", title, message, link)
}

func (s *NotificationService) CreateAdminNotification(ctx context.Context, adminID int64, kind, title, message, link string) (Notification, error) {
	if adminID <= 0 {
		return Notification{}, ErrNotificationPrincipal
	}
	return s.create(ctx, "admin", adminID, kind, title, message, link)
}

// NotifyOtherAdminsLogin stores the WebUI-only admin-login event for every
// other administrator who has left that event enabled.
func (s *NotificationService) NotifyOtherAdminsLogin(ctx context.Context, adminID int64, title, message, link string) error {
	if s == nil || s.store == nil || s.store.UsersDB == nil || adminID <= 0 {
		return ErrNotificationPrincipal
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id FROM admins WHERE id<>?`, adminID)
	if err != nil {
		return err
	}
	var recipients []int64
	for rows.Next() {
		var recipientID int64
		if err := rows.Scan(&recipientID); err != nil {
			return errors.Join(err, rows.Close())
		}
		recipients = append(recipients, recipientID)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	prefs := NewAdminPreferenceService(s.store)
	for _, recipientID := range recipients {
		settings, err := prefs.Get(ctx, recipientID)
		if err != nil {
			return err
		}
		if settings.Notifications.WebUI["admin_login"] {
			if _, err := s.CreateAdminNotification(ctx, recipientID, "info", title, message, link); err != nil {
				return err
			}
		}
	}
	return nil
}

// NotifyAdminsEvent emits a configured operational event to each Server Admin.
// Informational update, SSL lifecycle, and scheduler failure events honor each
// admin's WebUI choice; update staging, installation, and failure records are always stored.
func (s *NotificationService) NotifyAdminsEvent(ctx context.Context, event, kind, title, message string) error {
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return ErrNotificationInvalid
	}
	switch event {
	case "update_available", "update_staged", "update_installed", "update_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "backup_failed", "configuration_error", "disk_low", "scheduler_error", "database_error", "database_recovered":
	default:
		return ErrNotificationInvalid
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id FROM admins`)
	if err != nil {
		return err
	}
	var admins []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		admins = append(admins, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	preferences := NewAdminPreferenceService(s.store)
	for _, adminID := range admins {
		if event == "update_available" || event == "ssl_expiring" || event == "ssl_renewed" || event == "ssl_renewal_failed" || event == "backup_failed" || event == "disk_low" || event == "scheduler_error" {
			settings, err := preferences.Get(ctx, adminID)
			if err != nil {
				return err
			}
			if !settings.Notifications.WebUI[event] {
				continue
			}
		}
		var exists int
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT 1 FROM admin_notifications WHERE admin_id=? AND title=? LIMIT 1`, adminID, title).Scan(&exists)
		cancelQuery()
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := s.CreateAdminNotification(ctx, adminID, kind, title, message, ""); err != nil {
			return err
		}
	}
	return nil
}

func (s *NotificationService) create(ctx context.Context, ownerType string, ownerID int64, kind, title, message, link string) (Notification, error) {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil {
		return Notification{}, err
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	title = strings.TrimSpace(title)
	if s == nil || s.store == nil || s.store.UsersDB == nil || !validNotificationType(kind) || title == "" || len(title) > 120 || len(message) > 2048 || !validNotificationLink(link) {
		return Notification{}, ErrNotificationInvalid
	}
	id, err := newNotificationID()
	if err != nil {
		return Notification{}, err
	}
	now := time.Now().UTC().Unix()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+table+" (id,"+ownerColumn+",type,title,message,link,is_read,created_at) VALUES (?,?,?,?,?,?,0,?)", id, ownerID, kind, title, message, link, now); err != nil {
			return err
		}
		return trimNotifications(ctx, tx, table, ownerColumn, ownerID, now-int64(s.retentionPeriod().Seconds()))
	})
	if err != nil {
		return Notification{}, err
	}
	return Notification{ID: id, Type: kind, Title: title, Message: message, Link: link, CreatedAt: time.Unix(now, 0).UTC()}, nil
}

func trimNotifications(ctx context.Context, tx *sql.Tx, table, ownerColumn string, ownerID, cutoff int64) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+ownerColumn+"=? AND created_at<?", ownerID, cutoff); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM "+table+" WHERE "+ownerColumn+"=? ORDER BY created_at DESC,id DESC", ownerID)
	if err != nil {
		return err
	}
	var overflow []string
	index := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return errors.Join(err, rows.Close())
		}
		if index >= NotificationMaxStored {
			overflow = append(overflow, id)
		}
		index++
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range overflow {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+ownerColumn+"=? AND id=?", ownerID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *NotificationService) ListUserNotifications(ctx context.Context, userID int64, limit int) ([]Notification, error) {
	return s.list(ctx, "user", userID, limit, false)
}

func (s *NotificationService) ListAdminNotifications(ctx context.Context, adminID int64, limit int) ([]Notification, error) {
	return s.list(ctx, "admin", adminID, limit, false)
}

func (s *NotificationService) ListUnreadAdminNotifications(ctx context.Context, adminID int64, limit int) ([]Notification, error) {
	return s.list(ctx, "admin", adminID, limit, true)
}

func (s *NotificationService) list(ctx context.Context, ownerType string, ownerID int64, limit int, unreadOnly bool) ([]Notification, error) {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return nil, ErrNotificationPrincipal
	}
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return nil, ErrNotificationInvalid
	}
	if limit < 1 || limit > NotificationMaxList {
		limit = NotificationMaxList
	}
	cutoff := time.Now().UTC().Add(-s.retentionPeriod()).Unix()
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	_, err = s.store.UsersDB.ExecContext(writeCtx, "DELETE FROM "+table+" WHERE "+ownerColumn+"=? AND created_at<?", ownerID, cutoff)
	cancelWrite()
	if err != nil {
		return nil, err
	}
	query := "SELECT id,type,title,message,link,is_read,created_at FROM " + table + " WHERE " + ownerColumn + "=? AND created_at>=?"
	if unreadOnly {
		query += " AND is_read=0"
	}
	query += " ORDER BY created_at DESC,id DESC LIMIT ?"
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, query, ownerID, cutoff, limit)
	if err != nil {
		return nil, err
	}
	items := make([]Notification, 0)
	for rows.Next() {
		var item Notification
		var read bool
		var created int64
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &created); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		item.Read = read
		item.CreatedAt = time.Unix(created, 0).UTC()
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close notification rows: %w", err)
	}
	return items, nil
}

func (s *NotificationService) UserUnreadCount(ctx context.Context, userID int64) (int64, error) {
	return s.unreadCount(ctx, "user", userID)
}

func (s *NotificationService) AdminUnreadCount(ctx context.Context, adminID int64) (int64, error) {
	return s.unreadCount(ctx, "admin", adminID)
}

func (s *NotificationService) unreadCount(ctx context.Context, ownerType string, ownerID int64) (int64, error) {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return 0, ErrNotificationPrincipal
	}
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return 0, ErrNotificationInvalid
	}
	var count int64
	cutoff := time.Now().UTC().Add(-s.retentionPeriod()).Unix()
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	_, err = s.store.UsersDB.ExecContext(writeCtx, "DELETE FROM "+table+" WHERE "+ownerColumn+"=? AND created_at<?", ownerID, cutoff)
	cancelWrite()
	if err != nil {
		return 0, err
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, "SELECT COUNT(*) FROM "+table+" WHERE "+ownerColumn+"=? AND is_read=0 AND created_at>=?", ownerID, cutoff).Scan(&count)
	cancelQuery()
	return count, err
}

func (s *NotificationService) MarkUserRead(ctx context.Context, userID int64, id string) error {
	return s.markRead(ctx, "user", userID, id)
}

func (s *NotificationService) MarkAdminRead(ctx context.Context, adminID int64, id string) error {
	return s.markRead(ctx, "admin", adminID, id)
}

func (s *NotificationService) markRead(ctx context.Context, ownerType string, ownerID int64, id string) error {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return ErrNotificationPrincipal
	}
	if s == nil || s.store == nil || s.store.UsersDB == nil || strings.TrimSpace(id) == "" {
		return ErrNotificationInvalid
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	result, err := s.store.UsersDB.ExecContext(writeCtx, "UPDATE "+table+" SET is_read=1 WHERE "+ownerColumn+"=? AND id=?", ownerID, id)
	cancelWrite()
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrNotificationNotFound
	}
	return nil
}

func (s *NotificationService) MarkAllUserRead(ctx context.Context, userID int64) (int64, error) {
	return s.markAllRead(ctx, "user", userID)
}

func (s *NotificationService) MarkAllAdminRead(ctx context.Context, adminID int64) (int64, error) {
	return s.markAllRead(ctx, "admin", adminID)
}

// ClearUserNotifications removes notification-center records owned by the user.
// Security audit events remain in the audit log.
func (s *NotificationService) ClearUserNotifications(ctx context.Context, userID int64) error {
	return s.clearNotifications(ctx, "user", userID)
}

// ClearAdminNotifications removes notification-center records owned by the admin.
// Security audit events remain in the audit log.
func (s *NotificationService) ClearAdminNotifications(ctx context.Context, adminID int64) error {
	return s.clearNotifications(ctx, "admin", adminID)
}

func (s *NotificationService) clearNotifications(ctx context.Context, ownerType string, ownerID int64) error {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return ErrNotificationPrincipal
	}
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return ErrNotificationInvalid
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	_, err = s.store.UsersDB.ExecContext(writeCtx, "DELETE FROM "+table+" WHERE "+ownerColumn+"=?", ownerID)
	cancelWrite()
	return err
}

func (s *NotificationService) markAllRead(ctx context.Context, ownerType string, ownerID int64) (int64, error) {
	table, ownerColumn, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return 0, ErrNotificationPrincipal
	}
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return 0, ErrNotificationInvalid
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	result, err := s.store.UsersDB.ExecContext(writeCtx, "UPDATE "+table+" SET is_read=1 WHERE "+ownerColumn+"=? AND is_read=0", ownerID)
	cancelWrite()
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func notificationTable(ownerType string) (string, string, error) {
	switch ownerType {
	case "user":
		return "user_notifications", "user_id", nil
	case "admin":
		return "admin_notifications", "admin_id", nil
	default:
		return "", "", ErrNotificationPrincipal
	}
}

func validNotificationType(kind string) bool {
	switch kind {
	case "success", "info", "warning", "error", "security":
		return true
	default:
		return false
	}
}

func validNotificationLink(link string) bool {
	if link == "" {
		return true
	}
	if !strings.HasPrefix(link, "/") || strings.HasPrefix(link, "//") || strings.ContainsAny(link, "\\\r\n\x00") {
		return false
	}
	parsed, err := url.Parse(link)
	return err == nil && !parsed.IsAbs() && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/") && !strings.HasPrefix(parsed.Path, "//")
}

func newNotificationID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate notification ID: %w", err)
	}
	return "notif_" + hex.EncodeToString(random[:]), nil
}
