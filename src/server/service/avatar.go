package service

import (
	"context"
	"crypto/md5"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	if settings.Type == "url" && settings.URL != nil {
		out := map[string]string{}
		for _, size := range []int{256, 128, 64, 32} {
			out[strconv.Itoa(size)] = *settings.URL
		}
		return out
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
	hash := md5.Sum([]byte(email))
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
	err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT avatar_type, avatar_url, email FROM users WHERE id = ?`, userID,
	).Scan(&settings.Type, &rawURL, &email)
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
	err = s.store.UsersDB.QueryRowContext(ctx,
		`SELECT o.avatar_type, o.avatar_url, u.email FROM organizations o JOIN users u ON o.owner_id = u.id WHERE o.id = ?`, org.ID,
	).Scan(&settings.Type, &rawURL, &email)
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
	case "url":
		if settings.URL == nil {
			return errors.New("avatar URL is required")
		}
		return ValidateAvatarURL(ctx, *settings.URL)
	default:
		return errors.New("avatar type must be gravatar, upload, or url")
	}
}

func normalizeAvatarSettings(settings AvatarSettings) AvatarSettings {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	if settings.Type == "" {
		settings.Type = "gravatar"
	}
	if settings.URL != nil {
		trimmed := strings.TrimSpace(*settings.URL)
		settings.URL = &trimmed
	}
	return settings
}

// ValidateAvatarURL requires HTTPS and validates the image response while
// blocking redirects and connections to non-public IP addresses.
func ValidateAvatarURL(ctx context.Context, raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil {
		return errors.New("avatar URL must be a valid HTTPS URL")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("avatar host cannot be resolved")
		}
		var dialErr error
		for _, ip := range ips {
			if !isPublicAvatarIP(ip.IP) {
				continue
			}
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			dialErr = err
		}
		if dialErr != nil {
			return nil, dialErr
		}
		return nil, errors.New("avatar host resolves to a non-public address")
	}}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, parsed.String(), nil)
	if err != nil {
		return errors.New("avatar URL is invalid")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("cannot reach avatar URL")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("avatar URL did not return an image")
	}
	if !allowedAvatarContentType(response.Header.Get("Content-Type")) {
		return errors.New("avatar URL does not point to a supported raster image")
	}
	if response.ContentLength > 2*1024*1024 {
		return errors.New("avatar too large (max 2 MB)")
	}
	return nil
}

func allowedAvatarContentType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0])) {
	case "image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp", "image/x-icon", "image/vnd.microsoft.icon":
		return true
	default:
		return false
	}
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
