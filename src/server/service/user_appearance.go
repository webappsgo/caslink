package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidUserAppearance = errors.New("invalid user appearance preferences")

// UserAppearancePreferences stores the user's locale-independent display choices.
type UserAppearancePreferences struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

func DefaultUserAppearancePreferences() UserAppearancePreferences {
	return UserAppearancePreferences{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
}

func (s *AuthService) GetUserAppearancePreferences(ctx context.Context, userID int64) (UserAppearancePreferences, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return UserAppearancePreferences{}, ErrInvalidUserAppearance
	}
	prefs := DefaultUserAppearancePreferences()
	if _, err := execContextWithTimeout(ctx, s.store.UsersDB, `INSERT OR IGNORE INTO user_preferences(user_id) VALUES(?)`, userID); err != nil {
		return UserAppearancePreferences{}, err
	}
	var raw string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT preferences FROM user_preferences WHERE user_id=?`, userID).Scan(&raw)
	cancelQuery()
	if err == sql.ErrNoRows {
		return prefs, nil
	}
	if err != nil {
		return UserAppearancePreferences{}, err
	}
	var document struct {
		Appearance UserAppearancePreferences `json:"appearance"`
	}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		return UserAppearancePreferences{}, fmt.Errorf("decode user appearance preferences: %w", err)
	}
	stored := document.Appearance
	if stored.Theme == "dark" || stored.Theme == "light" || stored.Theme == "auto" {
		prefs.Theme = stored.Theme
	}
	if stored.FontSize == "small" || stored.FontSize == "medium" || stored.FontSize == "large" {
		prefs.FontSize = stored.FontSize
	}
	prefs.ReduceMotion = stored.ReduceMotion
	if stored.DateFormat == "auto" || stored.DateFormat == "YYYY-MM-DD" || stored.DateFormat == "MM/DD/YYYY" || stored.DateFormat == "DD/MM/YYYY" {
		prefs.DateFormat = stored.DateFormat
	}
	if stored.TimeFormat == "auto" || stored.TimeFormat == "12h" || stored.TimeFormat == "24h" {
		prefs.TimeFormat = stored.TimeFormat
	}
	return prefs, nil
}

func (s *AuthService) SaveUserAppearancePreferences(ctx context.Context, userID int64, prefs UserAppearancePreferences) error {
	if s == nil || s.store == nil || userID <= 0 {
		return ErrInvalidUserAppearance
	}
	if (prefs.Theme != "dark" && prefs.Theme != "light" && prefs.Theme != "auto") ||
		(prefs.FontSize != "small" && prefs.FontSize != "medium" && prefs.FontSize != "large") ||
		(prefs.DateFormat != "auto" && prefs.DateFormat != "YYYY-MM-DD" && prefs.DateFormat != "MM/DD/YYYY" && prefs.DateFormat != "DD/MM/YYYY") ||
		(prefs.TimeFormat != "auto" && prefs.TimeFormat != "12h" && prefs.TimeFormat != "24h") {
		return fmt.Errorf("invalid appearance preferences")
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
		appearance, err := json.Marshal(prefs)
		if err != nil {
			return err
		}
		document["appearance"] = appearance
		data, err := json.Marshal(document)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET preferences=excluded.preferences,updated_at=CURRENT_TIMESTAMP`, userID, string(data)); err != nil {
			return err
		}
		return nil
	})
}
