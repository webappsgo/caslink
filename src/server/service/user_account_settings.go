package service

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type UserAccountSettings struct {
	DisplayName *string `json:"display_name"`
	Bio         *string `json:"bio"`
	Location    string  `json:"location"`
	Website     string  `json:"website"`
	Timezone    *string `json:"timezone"`
}

type UserAccountSettingsUpdate struct {
	DisplayName *string
	Bio         *string
	Location    *string
	Website     *string
	Timezone    *string
}

func (s *AuthService) GetUserAccountSettings(ctx context.Context, userID int64) (UserAccountSettings, error) {
	var settings UserAccountSettings
	var timezone string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT display_name,bio,location,website,timezone FROM users WHERE id=?`, userID).Scan(
		&settings.DisplayName, &settings.Bio, &settings.Location, &settings.Website, &timezone,
	)
	cancelQuery()
	if err != nil {
		return UserAccountSettings{}, err
	}
	if strings.TrimSpace(timezone) != "" {
		settings.Timezone = &timezone
	}
	return settings, nil
}

func (s *AuthService) UpdateUserAccountSettings(ctx context.Context, userID int64, update UserAccountSettingsUpdate) (UserAccountSettings, error) {
	fields := make([]string, 0, 5)
	args := make([]any, 0, 6)
	if update.DisplayName != nil {
		value := strings.TrimSpace(*update.DisplayName)
		if len([]rune(value)) > 80 {
			return UserAccountSettings{}, fmt.Errorf("display_name exceeds 80 characters")
		}
		fields = append(fields, "display_name=?")
		args = append(args, value)
	}
	if update.Bio != nil {
		value := strings.TrimSpace(*update.Bio)
		if len([]rune(value)) > 500 {
			return UserAccountSettings{}, fmt.Errorf("bio exceeds 500 characters")
		}
		fields = append(fields, "bio=?")
		args = append(args, value)
	}
	if update.Location != nil {
		fields = append(fields, "location=?")
		args = append(args, strings.TrimSpace(*update.Location))
	}
	if update.Website != nil {
		value := strings.TrimSpace(*update.Website)
		if value != "" {
			parsed, err := url.Parse(value)
			if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
				return UserAccountSettings{}, fmt.Errorf("website must be an HTTPS URL")
			}
		}
		fields = append(fields, "website=?")
		args = append(args, value)
	}
	if update.Timezone != nil {
		value := strings.TrimSpace(*update.Timezone)
		if value != "" {
			if _, err := time.LoadLocation(value); err != nil {
				return UserAccountSettings{}, fmt.Errorf("invalid timezone")
			}
		}
		fields = append(fields, "timezone=?")
		args = append(args, value)
	}
	if len(fields) == 0 {
		return UserAccountSettings{}, fmt.Errorf("no account settings provided")
	}
	args = append(args, userID)
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET `+strings.Join(fields, ",")+` WHERE id=?`, args...)
	if err != nil {
		return UserAccountSettings{}, err
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		if err != nil {
			return UserAccountSettings{}, err
		}
		return UserAccountSettings{}, sql.ErrNoRows
	}
	return s.GetUserAccountSettings(ctx, userID)
}
