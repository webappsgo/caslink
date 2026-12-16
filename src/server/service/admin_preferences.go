package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// AdminPreferences stores per-admin appearance and notification choices.
type AdminPreferences struct {
	Theme         string                       `json:"theme"`
	FontSize      string                       `json:"font_size"`
	ReduceMotion  bool                         `json:"reduce_motion"`
	DateFormat    string                       `json:"date_format"`
	TimeFormat    string                       `json:"time_format"`
	Notifications AdminNotificationPreferences `json:"notifications"`
}

// AdminNotificationPreferences stores each event preference by delivery channel.
type AdminNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

func defaultAdminNotifications() AdminNotificationPreferences {
	return AdminNotificationPreferences{
		WebUI: map[string]bool{"ssl_expiring": true, "ssl_renewed": true, "ssl_renewal_failed": true, "update_available": true, "disk_low": true, "backup_complete": false, "backup_failed": true, "scheduler_error": true, "scheduler_manual_run": true, "admin_login": true, "admin_logout": false},
		Email: map[string]bool{"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "update_available": false, "disk_low": true, "backup_complete": false, "backup_failed": true, "scheduler_error": true, "scheduler_manual_run": false, "admin_login": false, "admin_logout": false},
	}
}

// AdminPreferenceService persists preferences independently for each admin.
type AdminPreferenceService struct{ store *store.Store }

// NewAdminPreferenceService creates the admin preference service.
func NewAdminPreferenceService(st *store.Store) *AdminPreferenceService {
	return &AdminPreferenceService{store: st}
}

func (s *AdminPreferenceService) ensure(ctx context.Context) error {
	_, err := s.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS admin_preferences (admin_id INTEGER PRIMARY KEY, preferences_json TEXT NOT NULL, updated_at DATETIME NOT NULL)`)
	return err
}

// Get returns saved values or the PART 17 defaults for an admin.
func (s *AdminPreferenceService) Get(ctx context.Context, adminID int64) (AdminPreferences, error) {
	if err := s.ensure(ctx); err != nil {
		return AdminPreferences{}, fmt.Errorf("ensure admin preferences: %w", err)
	}
	out := AdminPreferences{Theme: "dark", FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h", Notifications: defaultAdminNotifications()}
	var raw string
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT preferences_json FROM admin_preferences WHERE admin_id = ?`, adminID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return AdminPreferences{}, fmt.Errorf("load admin preferences: %w", err)
	}
	var stored struct {
		Theme         string          `json:"theme"`
		FontSize      string          `json:"font_size"`
		ReduceMotion  bool            `json:"reduce_motion"`
		DateFormat    string          `json:"date_format"`
		TimeFormat    string          `json:"time_format"`
		Notifications json.RawMessage `json:"notifications"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return AdminPreferences{}, fmt.Errorf("decode admin preferences: %w", err)
	}
	if stored.Theme != "" {
		out.Theme = stored.Theme
	}
	if stored.FontSize != "" {
		out.FontSize = stored.FontSize
	}
	if stored.DateFormat != "" {
		out.DateFormat = stored.DateFormat
	}
	if stored.TimeFormat != "" {
		out.TimeFormat = stored.TimeFormat
	}
	out.ReduceMotion = stored.ReduceMotion
	var loaded AdminNotificationPreferences
	if len(stored.Notifications) > 0 && json.Unmarshal(stored.Notifications, &loaded) == nil && loaded.WebUI != nil && loaded.Email != nil {
		out.Notifications = defaultAdminNotifications()
		for key, value := range loaded.WebUI {
			if _, ok := out.Notifications.WebUI[key]; ok {
				out.Notifications.WebUI[key] = value
			}
		}
		for key, value := range loaded.Email {
			if _, ok := out.Notifications.Email[key]; ok {
				out.Notifications.Email[key] = value
			}
		}
	} else {
		var legacy map[string]bool
		if len(stored.Notifications) > 0 && json.Unmarshal(stored.Notifications, &legacy) == nil && legacy != nil {
			defaults := defaultAdminNotifications()
			for key, value := range legacy {
				switch key {
				case "session":
					defaults.WebUI["admin_login"] = value
				case "system":
					defaults.WebUI["disk_low"] = value
				case "backup":
					defaults.WebUI["backup_failed"] = value
				case "certificate":
					defaults.WebUI["ssl_expiring"] = value
				case "scheduled_task":
					defaults.WebUI["scheduler_error"] = value
				case "updates":
					defaults.WebUI["update_available"] = value
				}
			}
			out.Notifications = defaults
		} else {
			out.Notifications = defaultAdminNotifications()
		}
	}
	return out, nil
}

// Save persists a validated preference snapshot.
func (s *AdminPreferenceService) Save(ctx context.Context, adminID int64, prefs AdminPreferences) error {
	if err := s.ensure(ctx); err != nil {
		return fmt.Errorf("ensure admin preferences: %w", err)
	}
	body, err := json.Marshal(prefs)
	if err != nil {
		return fmt.Errorf("encode admin preferences: %w", err)
	}
	res, err := s.store.UsersDB.ExecContext(ctx, `UPDATE admin_preferences SET preferences_json = ?, updated_at = ? WHERE admin_id = ?`, string(body), time.Now().UTC(), adminID)
	if err != nil {
		return fmt.Errorf("update admin preferences: %w", err)
	}
	updated, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check admin preference update: %w", err)
	}
	if updated == 0 {
		if _, err := s.store.UsersDB.ExecContext(ctx, `INSERT INTO admin_preferences (admin_id, preferences_json, updated_at) VALUES (?, ?, ?)`, adminID, string(body), time.Now().UTC()); err != nil {
			return fmt.Errorf("insert admin preferences: %w", err)
		}
	}
	return nil
}
