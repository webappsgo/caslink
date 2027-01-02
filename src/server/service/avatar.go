package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// AvatarSettings is the persisted selection used for a user or organization.
type AvatarSettings struct {
	Type string  `json:"type"`
	URL  *string `json:"url,omitempty"`
}

// AvatarURLs returns the public variants for an avatar selection.
func AvatarURLs(settings AvatarSettings, email, ownerType string, ownerID int64) map[string]string {
	if settings.Type == "" {
		settings.Type = "gravatar"
	}
	if settings.Type == "upload" {
		prefix := "user"
		if ownerType == "org" {
			prefix = "org"
		}
		out := map[string]string{"original": fmt.Sprintf("/uploads/avatars/%s_%d_original.png", prefix, ownerID)}
		for _, size := range []int{256, 128, 64, 32} {
			out[strconv.Itoa(size)] = fmt.Sprintf("/uploads/avatars/%s_%d_%d.png", prefix, ownerID, size)
		}
		return out
	}
	email = strings.ToLower(strings.TrimSpace(email))
	hash := sha256.Sum256([]byte(email))
	out := map[string]string{}
	for _, size := range []int{256, 128, 64, 32} {
		out[strconv.Itoa(size)] = fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=%d&d=identicon", hash, size)
	}
	return out
}

// GetUserAvatar loads the caller's persisted avatar settings and email.
func (s *AuthService) GetUserAvatar(ctx context.Context, userID int64) (AvatarSettings, string, error) {
	var settings AvatarSettings
	var rawURL sql.NullString
	var email string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT avatar_type, avatar_url, email FROM users WHERE id = ?`, userID,
	).Scan(&settings.Type, &rawURL, &email)
	cancelQuery()
	if err != nil {
		return AvatarSettings{}, "", err
	}
	if rawURL.Valid {
		settings.URL = &rawURL.String
	}
	settings = normalizeAvatarSettings(settings)
	return settings, email, nil
}

// SetUserAvatar updates a regular user's avatar settings.
func (s *AuthService) SetUserAvatar(ctx context.Context, userID int64, settings AvatarSettings) error {
	settings = normalizeAvatarSettings(settings)
	if err := validateAvatarSettings(ctx, settings); err != nil {
		return err
	}
	var avatarURL any
	if settings.URL != nil {
		avatarURL = *settings.URL
	}
	result, err := s.store.UsersDB.ExecContext(ctx,
		`UPDATE users SET avatar_type = ?, avatar_url = ? WHERE id = ?`, settings.Type, avatarURL, userID)
	if err != nil {
		return fmt.Errorf("update user avatar: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		if err != nil {
			return fmt.Errorf("check user avatar update: %w", err)
		}
		return errors.New("user not found")
	}
	return nil
}

// SetUserAvatarWithAssets persists the avatar selection and its owned file references together.
func (s *AuthService) SetUserAvatarWithAssets(ctx context.Context, userID int64, settings AvatarSettings, paths []string) error {
	settings = normalizeAvatarSettings(settings)
	if settings.Type != "upload" || userID <= 0 || len(paths) != 5 {
		return errors.New("uploaded avatar references are invalid")
	}
	if err := validateAvatarSettings(ctx, settings); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		want[fmt.Sprintf("user_%d_%s.png", userID, variant)] = true
	}
	for _, path := range paths {
		if !want[path] {
			return errors.New("uploaded avatar reference is outside the account asset set")
		}
		delete(want, path)
	}
	if len(want) != 0 {
		return errors.New("uploaded avatar references are incomplete")
	}
	encoded, err := json.Marshal(paths)
	if err != nil {
		return fmt.Errorf("encode uploaded avatar references: %w", err)
	}
	var avatarURL any
	if settings.URL != nil {
		avatarURL = *settings.URL
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE users SET avatar_type=?,avatar_url=?,avatar_paths=? WHERE id=?`, settings.Type, avatarURL, string(encoded), userID)
		if err != nil {
			return fmt.Errorf("update uploaded user avatar: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check uploaded user avatar update: %w", err)
		}
		if changed == 0 {
			return errors.New("user not found")
		}
		return nil
	})
}

// GetOrganizationAvatar loads persisted avatar settings and the contact email
// used to produce the organization's default Gravatar URL.
func (s *OrgService) GetOrganizationAvatar(ctx context.Context, slug string) (AvatarSettings, string, *Organization, error) {
	org, err := s.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		return AvatarSettings{}, "", nil, err
	}
	var settings AvatarSettings
	var rawURL sql.NullString
	var email string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT o.avatar_type, o.avatar_url, u.email FROM organizations o JOIN users u ON o.owner_id = u.id WHERE o.id = ?`, org.ID,
	).Scan(&settings.Type, &rawURL, &email)
	cancelQuery()
	if err != nil {
		return AvatarSettings{}, "", nil, err
	}
	if rawURL.Valid {
		settings.URL = &rawURL.String
	}
	settings = normalizeAvatarSettings(settings)
	return settings, email, org, nil
}

// SetOrganizationAvatar updates an organization avatar.
func (s *OrgService) SetOrganizationAvatar(ctx context.Context, orgID int64, settings AvatarSettings) error {
	settings = normalizeAvatarSettings(settings)
	if err := validateAvatarSettings(ctx, settings); err != nil {
		return err
	}
	var avatarURL any
	if settings.URL != nil {
		avatarURL = *settings.URL
	}
	result, err := s.store.UsersDB.ExecContext(ctx,
		`UPDATE organizations SET avatar_type = ?, avatar_url = ?, updated_at = ? WHERE id = ?`, settings.Type, avatarURL, time.Now(), orgID)
	if err != nil {
		return fmt.Errorf("update organization avatar: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		if err != nil {
			return fmt.Errorf("check organization avatar update: %w", err)
		}
		return errors.New("organization not found")
	}
	return nil
}

func validateAvatarSettings(ctx context.Context, settings AvatarSettings) error {
	switch settings.Type {
	case "gravatar":
		return nil
	case "upload":
		return nil
	default:
		return errors.New("avatar type must be gravatar or upload")
	}
}

func normalizeAvatarSettings(settings AvatarSettings) AvatarSettings {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	if settings.Type == "" {
		settings.Type = "gravatar"
	}
	if settings.Type == "gravatar" || settings.Type == "upload" {
		settings.URL = nil
	}
	return settings
}

// ValidateAvatarURL rejects external avatar URLs by policy.
func ValidateAvatarURL(string) error {
	return errors.New("external avatar URLs are not supported; upload a raster image")
}

func isPublicAvatarIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, cidr := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return false
		}
	}
	return true
}
