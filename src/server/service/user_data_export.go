package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

var ErrUserDataExportUnavailable = errors.New("user data export unavailable")

type userDataExport struct {
	Format        int                          `json:"format"`
	Profile       userDataExportProfile        `json:"profile"`
	Preferences   json.RawMessage              `json:"preferences"`
	Consents      []UserConsent                `json:"consents"`
	Links         []userDataExportLink         `json:"links"`
	DailyStats    []userDataExportDailyStat    `json:"daily_stats"`
	QRCodes       []userDataExportQRCode       `json:"qr_codes"`
	Memberships   []userDataExportMembership   `json:"organization_memberships"`
	CustomDomains []userDataExportCustomDomain `json:"custom_domains"`
	Notifications []userDataExportNotification `json:"notifications"`
	Requests      []userDataExportRequest      `json:"data_requests"`
	Sessions      []userDataExportSession      `json:"sessions"`
	Passkeys      []userDataExportPasskey      `json:"passkeys"`
	ProfileAssets []userDataExportAsset        `json:"profile_assets"`
	Billing       *userDataExportBilling       `json:"billing,omitempty"`
}

type userDataExportLink struct {
	ShortCode         string  `json:"short_code"`
	LongURL           string  `json:"long_url"`
	Title             *string `json:"title,omitempty"`
	Description       *string `json:"description,omitempty"`
	CustomCode        bool    `json:"custom_code"`
	PasswordProtected bool    `json:"password_protected"`
	ExpiresAt         *string `json:"expires_at,omitempty"`
	Visibility        string  `json:"visibility"`
	Tags              *string `json:"tags,omitempty"`
	UTMSource         *string `json:"utm_source,omitempty"`
	UTMMedium         *string `json:"utm_medium,omitempty"`
	UTMCampaign       *string `json:"utm_campaign,omitempty"`
	UTMTerm           *string `json:"utm_term,omitempty"`
	UTMContent        *string `json:"utm_content,omitempty"`
	GeoMode           string  `json:"geo_mode"`
	GeoCountries      *string `json:"geo_countries,omitempty"`
	MobileURL         *string `json:"mobile_url,omitempty"`
	DesktopURL        *string `json:"desktop_url,omitempty"`
	TabletURL         *string `json:"tablet_url,omitempty"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

type userDataExportDailyStat struct {
	ShortCode string `json:"short_code"`
	Date      string `json:"date"`
	Clicks    int64  `json:"clicks"`
	UniqueIPs int64  `json:"unique_ips"`
}

type userDataExportQRCode struct {
	ShortCode string  `json:"short_code"`
	Format    string  `json:"format"`
	Size      int     `json:"size"`
	Style     *string `json:"style,omitempty"`
	Data      string  `json:"data_base64"`
	CreatedAt string  `json:"created_at"`
}

type userDataExportMembership struct {
	Organization string `json:"organization"`
	Slug         string `json:"slug"`
	Role         string `json:"role"`
	JoinedAt     string `json:"joined_at"`
}

type userDataExportCustomDomain struct {
	Domain             string  `json:"domain"`
	IsApex             bool    `json:"is_apex"`
	IsWildcard         bool    `json:"is_wildcard"`
	WebEnabled         bool    `json:"web_enabled"`
	CoverSubdomains    bool    `json:"cover_subdomains"`
	VerificationStatus string  `json:"verification_status"`
	VerifiedAt         *string `json:"verified_at,omitempty"`
	LastCheckAt        *string `json:"last_check_at,omitempty"`
	CheckCount         int64   `json:"check_count"`
	SSLEnabled         bool    `json:"ssl_enabled"`
	SSLStatus          string  `json:"ssl_status"`
	SSLProvider        *string `json:"ssl_provider,omitempty"`
	SSLIssuedAt        *string `json:"ssl_issued_at,omitempty"`
	SSLExpiresAt       *string `json:"ssl_expires_at,omitempty"`
	CreatedAt          string  `json:"created_at"`
	UpdatedAt          string  `json:"updated_at"`
}

type userDataExportNotification struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Link      string `json:"link"`
	IsRead    bool   `json:"is_read"`
	CreatedAt string `json:"created_at"`
}

type userDataExportRequest struct {
	ID           string  `json:"id"`
	Kind         string  `json:"kind"`
	Status       string  `json:"status"`
	CreatedAt    string  `json:"created_at"`
	UpdatedAt    string  `json:"updated_at"`
	CoolingUntil *string `json:"cooling_until,omitempty"`
	TerminalAt   *string `json:"terminal_at,omitempty"`
	ExpiresAt    *string `json:"expires_at,omitempty"`
	ExportSize   int64   `json:"export_size"`
	ErrorCode    string  `json:"error_code"`
}

type userDataExportSession struct {
	IPAddress  string  `json:"ip_address"`
	UserAgent  *string `json:"user_agent,omitempty"`
	CreatedAt  int64   `json:"created_at"`
	ExpiresAt  int64   `json:"expires_at"`
	LastActive int64   `json:"last_active"`
}

type userDataExportPasskey struct {
	Name      string  `json:"name"`
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used,omitempty"`
}

type userDataExportProfile struct {
	Username      string  `json:"username"`
	Email         string  `json:"email"`
	EmailVerified bool    `json:"email_verified"`
	DisplayName   *string `json:"display_name,omitempty"`
	Bio           *string `json:"bio,omitempty"`
	AvatarType    string  `json:"avatar_type"`
	AvatarURL     *string `json:"avatar_url,omitempty"`
	Visibility    string  `json:"visibility"`
	OrgVisibility bool    `json:"org_visibility"`
	ShowEmail     bool    `json:"show_email"`
	ShowActivity  bool    `json:"show_activity"`
	ShowOrgs      bool    `json:"show_orgs"`
	Searchable    bool    `json:"searchable"`
	CreatedAt     string  `json:"created_at"`
	LastLogin     *string `json:"last_login,omitempty"`
}

type userDataExportAsset struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Data        string `json:"data_base64"`
}

// BuildExportPayload collects account data, aggregate link analytics, and
// uploaded profile-avatar files without including authentication secrets or
// other visitors' click records.
func (s *UserDataService) BuildExportPayload(ctx context.Context, userID int64) ([]byte, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return nil, errors.New("invalid user data export owner")
	}
	ctx, cancelExport := context.WithTimeout(ctx, time.Minute)
	defer cancelExport()
	exportGroups := privacyOwnershipExportGroups()
	var profile userDataExportProfile
	var displayName, bio, avatarURL, lastLogin sql.NullString
	var createdAt string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT username,email,email_verified,display_name,bio,avatar_type,avatar_url,visibility,org_visibility,show_email,show_activity,show_orgs,searchable,created_at,last_login FROM users WHERE id=?`, userID).Scan(
		&profile.Username, &profile.Email, &profile.EmailVerified, &displayName, &bio, &profile.AvatarType, &avatarURL,
		&profile.Visibility, &profile.OrgVisibility, &profile.ShowEmail, &profile.ShowActivity, &profile.ShowOrgs,
		&profile.Searchable, &createdAt, &lastLogin,
	)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("load user data export profile: %w", err)
	}
	if displayName.Valid {
		profile.DisplayName = &displayName.String
	}
	if bio.Valid {
		profile.Bio = &bio.String
	}
	if avatarURL.Valid {
		profile.AvatarURL = &avatarURL.String
	}
	profile.CreatedAt = createdAt
	if lastLogin.Valid {
		profile.LastLogin = &lastLogin.String
	}
	preferences := json.RawMessage(`{}`)
	var storedPreferences string
	if exportGroups["preferences"] {
		queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
		err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT preferences FROM user_preferences WHERE user_id=?`, userID).Scan(&storedPreferences)
		cancelQuery()
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load user data export preferences: %w", err)
	}
	if err == nil {
		if !json.Valid([]byte(storedPreferences)) {
			return nil, errors.New("stored user preferences are invalid")
		}
		preferences = json.RawMessage(storedPreferences)
	}
	consents := []UserConsent{}
	if exportGroups["consents"] {
		consents, err = NewUserConsentService(s.store, nil).List(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export consents: %w", err)
		}
	}
	links := []userDataExportLink{}
	if exportGroups["links"] {
		links, err = s.loadExportLinks(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export links: %w", err)
		}
	}
	dailyStats := []userDataExportDailyStat{}
	if exportGroups["daily_stats"] {
		dailyStats, err = s.loadExportDailyStats(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export daily click statistics: %w", err)
		}
	}
	qrCodes := []userDataExportQRCode{}
	if exportGroups["qr_codes"] {
		qrCodes, err = s.loadExportQRCodes(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export QR codes: %w", err)
		}
	}
	memberships := []userDataExportMembership{}
	if exportGroups["memberships"] {
		memberships, err = s.loadExportMemberships(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export organization memberships: %w", err)
		}
	}
	domains := []userDataExportCustomDomain{}
	if exportGroups["custom_domains"] {
		domains, err = s.loadExportCustomDomains(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export custom domains: %w", err)
		}
	}
	notifications := []userDataExportNotification{}
	if exportGroups["notifications"] {
		notifications, err = s.loadExportNotifications(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export notifications: %w", err)
		}
	}
	requests := []userDataExportRequest{}
	if exportGroups["requests"] {
		requests, err = s.loadExportRequests(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export request history: %w", err)
		}
	}
	sessions := []userDataExportSession{}
	if exportGroups["sessions"] {
		sessions, err = s.loadExportSessions(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export session history: %w", err)
		}
	}
	passkeys := []userDataExportPasskey{}
	if exportGroups["passkeys"] {
		passkeys, err = s.loadExportPasskeys(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export passkeys: %w", err)
		}
	}
	assets := []userDataExportAsset{}
	if profile.AvatarType == "upload" {
		assets, err = s.readProfileAssets(ctx, userID, profile.AvatarType)
		if err != nil {
			return nil, err
		}
	}
	var billing *userDataExportBilling
	if s.billing != nil && exportGroups["billing"] {
		billing, err = s.billing.exportUserData(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("load user data export billing: %w", err)
		}
	}
	return json.Marshal(userDataExport{Format: 1, Profile: profile, Preferences: preferences, Consents: consents, Links: links, DailyStats: dailyStats, QRCodes: qrCodes, Memberships: memberships, CustomDomains: domains, Notifications: notifications, Requests: requests, Sessions: sessions, Passkeys: passkeys, ProfileAssets: assets, Billing: billing})
}

func (s *UserDataService) loadExportPasskeys(ctx context.Context, userID int64) ([]userDataExportPasskey, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT name,created_at,last_used FROM passkeys WHERE user_type='user' AND user_id=? AND state='active' ORDER BY created_at,id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportPasskey, 0)
	for rows.Next() {
		var item userDataExportPasskey
		var createdAt int64
		var lastUsed sql.NullInt64
		if err := rows.Scan(&item.Name, &createdAt, &lastUsed); err != nil {
			return nil, err
		}
		item.CreatedAt = time.Unix(createdAt, 0).UTC().Format(time.RFC3339)
		if lastUsed.Valid {
			formatted := time.Unix(lastUsed.Int64, 0).UTC().Format(time.RFC3339)
			item.LastUsed = &formatted
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportDailyStats(ctx context.Context, userID int64) ([]userDataExportDailyStat, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT u.short_code,d.date,d.clicks,d.unique_ips FROM click_daily_stats d JOIN urls u ON u.id=d.url_id WHERE u.user_id=? ORDER BY u.id,d.date`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportDailyStat, 0)
	for rows.Next() {
		var item userDataExportDailyStat
		if err := rows.Scan(&item.ShortCode, &item.Date, &item.Clicks, &item.UniqueIPs); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportQRCodes(ctx context.Context, userID int64) ([]userDataExportQRCode, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT u.short_code,q.format,q.size,q.style,q.data,q.created_at FROM qr_codes q JOIN urls u ON u.id=q.url_id WHERE u.user_id=? ORDER BY u.id,q.id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportQRCode, 0)
	for rows.Next() {
		var item userDataExportQRCode
		var style sql.NullString
		var data []byte
		if err := rows.Scan(&item.ShortCode, &item.Format, &item.Size, &style, &data, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Style = nullableStringPointer(style)
		item.Data = base64.StdEncoding.EncodeToString(data)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportMemberships(ctx context.Context, userID int64) ([]userDataExportMembership, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT o.name,o.slug,m.role,m.joined_at FROM org_members m JOIN organizations o ON o.id=m.org_id WHERE m.user_id=? ORDER BY o.id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportMembership, 0)
	for rows.Next() {
		var item userDataExportMembership
		if err := rows.Scan(&item.Organization, &item.Slug, &item.Role, &item.JoinedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportCustomDomains(ctx context.Context, userID int64) ([]userDataExportCustomDomain, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT domain,is_apex,is_wildcard,web_enabled,cover_subdomains,verification_status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_provider,ssl_issued_at,ssl_expires_at,created_at,updated_at FROM custom_domains WHERE owner_type='user' AND owner_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportCustomDomain, 0)
	for rows.Next() {
		var item userDataExportCustomDomain
		var verifiedAt, lastCheckAt, sslProvider, sslIssuedAt, sslExpiresAt sql.NullString
		if err := rows.Scan(&item.Domain, &item.IsApex, &item.IsWildcard, &item.WebEnabled, &item.CoverSubdomains, &item.VerificationStatus, &verifiedAt, &lastCheckAt, &item.CheckCount, &item.SSLEnabled, &item.SSLStatus, &sslProvider, &sslIssuedAt, &sslExpiresAt, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		item.VerifiedAt = nullableStringPointer(verifiedAt)
		item.LastCheckAt = nullableStringPointer(lastCheckAt)
		item.SSLProvider = nullableStringPointer(sslProvider)
		item.SSLIssuedAt = nullableStringPointer(sslIssuedAt)
		item.SSLExpiresAt = nullableStringPointer(sslExpiresAt)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportNotifications(ctx context.Context, userID int64) ([]userDataExportNotification, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT type,title,message,link,is_read,created_at FROM user_notifications WHERE user_id=? ORDER BY created_at,id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportNotification, 0)
	for rows.Next() {
		var item userDataExportNotification
		if err := rows.Scan(&item.Type, &item.Title, &item.Message, &item.Link, &item.IsRead, &item.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportRequests(ctx context.Context, userID int64) ([]userDataExportRequest, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,CASE kind WHEN 'delete' THEN 'deletion' ELSE kind END,status,created_at,updated_at,CASE WHEN kind='delete' AND status='queued' THEN run_after END,finished_at,CASE WHEN kind='export' AND status='ready' THEN run_after END,COALESCE(file_size,0),COALESCE(error_code,'') FROM privacy_requests WHERE user_id=? ORDER BY created_at,id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportRequest, 0)
	for rows.Next() {
		var item userDataExportRequest
		var createdAt, updatedAt int64
		var coolingUntil, terminalAt, expiresAt sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Kind, &item.Status, &createdAt, &updatedAt, &coolingUntil, &terminalAt, &expiresAt, &item.ExportSize, &item.ErrorCode); err != nil {
			return nil, err
		}
		item.CreatedAt = time.Unix(createdAt, 0).UTC().Format(time.RFC3339)
		item.UpdatedAt = time.Unix(updatedAt, 0).UTC().Format(time.RFC3339)
		if coolingUntil.Valid {
			value := time.Unix(coolingUntil.Int64, 0).UTC().Format(time.RFC3339)
			item.CoolingUntil = &value
		}
		if terminalAt.Valid {
			value := time.Unix(terminalAt.Int64, 0).UTC().Format(time.RFC3339)
			item.TerminalAt = &value
		}
		if expiresAt.Valid {
			value := time.Unix(expiresAt.Int64, 0).UTC().Format(time.RFC3339)
			item.ExpiresAt = &value
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportSessions(ctx context.Context, userID int64) ([]userDataExportSession, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT ip_address,user_agent,created_at,expires_at,last_active FROM user_sessions WHERE user_id=? ORDER BY created_at,id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]userDataExportSession, 0)
	for rows.Next() {
		var item userDataExportSession
		var userAgent sql.NullString
		if err := rows.Scan(&item.IPAddress, &userAgent, &item.CreatedAt, &item.ExpiresAt, &item.LastActive); err != nil {
			return nil, err
		}
		item.UserAgent = nullableStringPointer(userAgent)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *UserDataService) loadExportLinks(ctx context.Context, userID int64) ([]userDataExportLink, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT short_code,long_url,title,description,custom_code,(password_hash <> ''),expires_at,visibility,tags,utm_source,utm_medium,utm_campaign,utm_term,utm_content,geo_mode,geo_countries,mobile_url,desktop_url,tablet_url,created_at,updated_at FROM urls WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	links := make([]userDataExportLink, 0)
	for rows.Next() {
		var link userDataExportLink
		var title, description, expiresAt, tags, utmSource, utmMedium, utmCampaign, utmTerm, utmContent, geoCountries, mobileURL, desktopURL, tabletURL sql.NullString
		if err := rows.Scan(&link.ShortCode, &link.LongURL, &title, &description, &link.CustomCode, &link.PasswordProtected, &expiresAt, &link.Visibility, &tags, &utmSource, &utmMedium, &utmCampaign, &utmTerm, &utmContent, &link.GeoMode, &geoCountries, &mobileURL, &desktopURL, &tabletURL, &link.CreatedAt, &link.UpdatedAt); err != nil {
			return nil, err
		}
		link.Title, link.Description = nullableStringPointer(title), nullableStringPointer(description)
		link.ExpiresAt, link.Tags = nullableStringPointer(expiresAt), nullableStringPointer(tags)
		link.UTMSource, link.UTMMedium, link.UTMCampaign = nullableStringPointer(utmSource), nullableStringPointer(utmMedium), nullableStringPointer(utmCampaign)
		link.UTMTerm, link.UTMContent, link.GeoCountries = nullableStringPointer(utmTerm), nullableStringPointer(utmContent), nullableStringPointer(geoCountries)
		link.MobileURL, link.DesktopURL, link.TabletURL = nullableStringPointer(mobileURL), nullableStringPointer(desktopURL), nullableStringPointer(tabletURL)
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return links, nil
}

func nullableStringPointer(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	return &value.String
}

// ProcessNextExport claims one queued export, collects the account snapshot,
// and publishes it through the encrypted export store.
func (s *UserDataService) ProcessNextExport(ctx context.Context) error {
	requestID, err := s.ClaimNextExport(ctx)
	if err != nil {
		return err
	}
	var userID int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT user_id FROM privacy_requests WHERE id=? AND kind='export' AND status='processing'`, requestID).Scan(&userID)
	cancelQuery()
	if err != nil {
		return s.finishRequestFailure(ctx, requestID, "export", "EXPORT_GENERATION_FAILED", fmt.Errorf("load export request owner: %w", err))
	}
	payload, err := s.BuildExportPayload(ctx, userID)
	if err != nil {
		return s.finishRequestFailure(ctx, requestID, "export", "EXPORT_GENERATION_FAILED", fmt.Errorf("collect user data export: %w", err))
	}
	if err := s.CompleteExport(ctx, requestID, payload); err != nil {
		return s.finishRequestFailure(ctx, requestID, "export", "EXPORT_GENERATION_FAILED", fmt.Errorf("complete user data export: %w", err))
	}
	return nil
}

func (s *UserDataService) readProfileAssets(ctx context.Context, userID int64, avatarType string) ([]userDataExportAsset, error) {
	if avatarType != "upload" {
		return []userDataExportAsset{}, nil
	}
	var encoded string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT avatar_paths FROM users WHERE id=?`, userID).Scan(&encoded)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("load uploaded profile asset references: %w", err)
	}
	var paths []string
	if err := json.Unmarshal([]byte(encoded), &paths); err != nil {
		return nil, errors.New("uploaded profile asset references are invalid")
	}
	if len(paths) == 0 {
		return nil, errors.New("uploaded profile asset references are missing")
	}
	if s.profileAssetDir == "" {
		return nil, errors.New("profile asset storage is unavailable")
	}
	allowed := map[string]bool{}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		allowed["user_"+fmt.Sprint(userID)+"_"+variant+".png"] = true
	}
	assets := make([]userDataExportAsset, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, reference := range paths {
		if !allowed[reference] || seen[reference] || filepath.Base(reference) != reference {
			return nil, errors.New("uploaded profile asset reference is outside the account asset set")
		}
		seen[reference] = true
		name := strings.TrimSuffix(strings.TrimPrefix(reference, "user_"+fmt.Sprint(userID)+"_"), ".png")
		path := filepath.Join(s.profileAssetDir, reference)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("load uploaded profile asset: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > 8<<20 {
			return nil, errors.New("uploaded profile asset is not a supported regular file")
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open uploaded profile asset: %w", err)
		}
		openedInfo, statErr := file.Stat()
		if statErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
			_ = file.Close()
			return nil, errors.New("uploaded profile asset changed while being read")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, (8<<20)+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		if len(data) > 8<<20 {
			return nil, errors.New("uploaded profile asset exceeds the export size limit")
		}
		assets = append(assets, userDataExportAsset{Name: name + ".png", ContentType: "image/png", Data: base64.StdEncoding.EncodeToString(data)})
	}
	return assets, nil
}

func (s *UserDataService) CompleteExport(ctx context.Context, requestID string, payload []byte) error {
	exportDir, encryptionKey := s.exportStorageSnapshot()
	if s == nil || s.store == nil || exportDir == "" || len(encryptionKey) != appcrypto.KeySize || len(payload) == 0 {
		return errors.New("export storage is not configured")
	}
	if _, err := uuid.Parse(requestID); err != nil {
		return errors.New("invalid export request ID")
	}
	var status string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT status FROM privacy_requests WHERE id=? AND kind='export'`, requestID).Scan(&status)
	cancelQuery()
	if err != nil || status != "processing" {
		return ErrUserDataExportUnavailable
	}
	if err := os.MkdirAll(exportDir, 0700); err != nil {
		return fmt.Errorf("create export storage directory: %w", err)
	}
	if err := os.Chmod(exportDir, 0700); err != nil {
		return fmt.Errorf("secure export storage directory: %w", err)
	}
	dirInfo, err := os.Lstat(exportDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("export storage directory is not a safe directory")
	}
	filePath := filepath.Join(exportDir, requestID+".json.gcm")
	sealed, err := appcrypto.EncryptGCM(encryptionKey, payload)
	if err != nil {
		return fmt.Errorf("encrypt export payload: %w", err)
	}
	temporaryPath := filePath + ".tmp"
	file, err := os.OpenFile(temporaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create encrypted export file: %w", err)
	}
	writeErr := func() error {
		if _, err := file.Write([]byte(sealed)); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		return file.Close()
	}()
	if writeErr != nil {
		_ = file.Close()
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("write encrypted export file: %w", writeErr)
	}
	if err := os.Rename(temporaryPath, filePath); err != nil {
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("publish encrypted export file: %w", err)
	}
	if err := os.Chmod(filePath, 0600); err != nil {
		return fmt.Errorf("secure encrypted export file: %w", err)
	}
	now := time.Now().UTC()
	expires := now.Add(7 * 24 * time.Hour)
	nowUnix, expiresUnix := now.Unix(), expires.Unix()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var request UserDataRequest
		if err := scanUserDataRequest(tx.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND kind='export' AND status='processing'`, requestID), &request); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='ready',updated_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,file_path=?,file_size=?,error_code=NULL,finished_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind='export' AND status='processing'`, nowUnix, expiresUnix, filePath, len(payload), nowUnix, requestID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrUserDataExportUnavailable
		}
		request.Status, request.ExpiresAt, request.TerminalAt, request.ExportSize = "ready", &expires, &now, int64(len(payload))
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_export_completed", "ready", int64(len(payload)))
	})
	if err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("mark export ready: %w", err)
	}
	return nil
}

func (s *UserDataService) DownloadExport(ctx context.Context, userID int64, requestID string) ([]byte, error) {
	exportDir, encryptionKey := s.exportStorageSnapshot()
	if s == nil || s.store == nil || exportDir == "" || len(encryptionKey) != appcrypto.KeySize {
		return nil, ErrUserDataExportUnavailable
	}
	if _, err := uuid.Parse(requestID); err != nil {
		return nil, ErrUserDataExportUnavailable
	}
	var filePath, status string
	var expires sql.NullInt64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT file_path,status,run_after FROM privacy_requests WHERE id=? AND user_id=? AND kind='export'`, requestID, userID).Scan(&filePath, &status, &expires)
	cancelQuery()
	if err != nil || status != "ready" || !expires.Valid {
		return nil, ErrUserDataExportUnavailable
	}
	if !time.Now().UTC().Before(time.Unix(expires.Int64, 0).UTC()) {
		if _, err := s.expireExport(ctx, userID, requestID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			slog.Warn("could not expire user data export", "request_id", requestID, "error", err)
		}
		return nil, ErrUserDataExportUnavailable
	}
	expectedPath := filepath.Join(exportDir, requestID+".json.gcm")
	if filePath != expectedPath {
		return nil, ErrUserDataExportUnavailable
	}
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, ErrUserDataExportUnavailable
	}
	sealed, err := os.ReadFile(filePath)
	if err != nil {
		return nil, ErrUserDataExportUnavailable
	}
	payload, err := appcrypto.DecryptGCM(encryptionKey, string(sealed))
	if err != nil {
		previous, previousErr := previousEncryptionKeyForGrace(ctx, s.store, encryptionKey)
		if previousErr != nil {
			slog.Warn("security.decrypt_failed", "table", "privacy_requests", "row_id", requestID)
			return nil, ErrUserDataExportUnavailable
		}
		payload, err = appcrypto.DecryptGCM(previous, string(sealed))
		if err != nil {
			slog.Warn("security.decrypt_failed", "table", "privacy_requests", "row_id", requestID)
			return nil, ErrUserDataExportUnavailable
		}
		resealed, sealErr := appcrypto.EncryptGCM(encryptionKey, payload)
		if sealErr != nil {
			return nil, ErrUserDataExportUnavailable
		}
		if err := replaceEncryptedExport(filePath, exportDir, []byte(resealed)); err != nil {
			return nil, ErrUserDataExportUnavailable
		}
	}
	return payload, nil
}

func replaceEncryptedExport(path, directory string, sealed []byte) error {
	temp, err := os.CreateTemp(directory, ".rotation-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	if err = temp.Chmod(0600); err == nil {
		_, err = temp.Write(sealed)
	}
	if err == nil {
		err = temp.Sync()
	}
	closeErr := temp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	err = dir.Sync()
	closeErr = dir.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

func (s *UserDataService) expireExport(ctx context.Context, userID int64, requestID string) (string, error) {
	now := time.Now().UTC()
	var filePath string
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var request UserDataRequest
		if err := scanUserDataRequest(tx.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND user_id=? AND kind='export' AND status='ready'`, requestID, userID), &request); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT file_path FROM privacy_requests WHERE id=? AND user_id=?`, requestID, userID).Scan(&filePath); err != nil {
			return err
		}
		exportDir, _ := s.exportStorageSnapshot()
		if filePath != filepath.Join(exportDir, requestID+".json.gcm") {
			return errors.New("stored export path does not match its request ID")
		}
		entry, ok := privacyOwnershipEntryFor("privacy_exports")
		if !ok || entry.cleanupAction != "file" {
			return errors.New("privacy export cleanup is not registered")
		}
		if err := enqueuePrivacyCleanup(ctx, tx, requestID, request.SubjectID, "file", entry.database+"."+entry.table, entry.cleanupAction, s.exportStorageSnapshotKey(), privacyCleanupReference{OwnerColumn: entry.ownerColumn, OwnerValue: requestID, Resource: filePath}, now.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='expired',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,file_path=NULL WHERE id=? AND user_id=? AND kind='export' AND status='ready'`, now.Unix(), now.Unix(), now.Unix(), requestID, userID); err != nil {
			return err
		}
		request.Status = "expired"
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_export_expired", "expired", request.ExportSize)
	})
	return filePath, err
}

// CleanupRetention expires ready exports and removes terminal request metadata
// only after its 30-day retention period. Call it from the internal scheduler.
func (s *UserDataService) CleanupRetention(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errors.New("user data service unavailable")
	}
	now := time.Now().UTC()
	queryCtx, cancelQuery := context.WithTimeout(ctx, time.Minute)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,user_id FROM privacy_requests WHERE kind='export' AND status='ready' AND run_after<=?`, now.Unix())
	if err != nil {
		return fmt.Errorf("find expired user data exports: %w", err)
	}
	type expiredExport struct {
		id     string
		userID int64
	}
	exports := make([]expiredExport, 0)
	for rows.Next() {
		var request expiredExport
		if err := rows.Scan(&request.id, &request.userID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan expired user data export: %w", err)
		}
		exports = append(exports, request)
	}
	rowErr, closeErr := rows.Err(), rows.Close()
	if rowErr != nil || closeErr != nil {
		return errors.Join(rowErr, closeErr)
	}
	for _, request := range exports {
		_, err := s.expireExport(ctx, request.userID, request.id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("expire user data export: %w", err)
		}
	}
	cutoff := now.Add(-30 * 24 * time.Hour).Unix()
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM privacy_requests WHERE finished_at IS NOT NULL AND finished_at<=? AND NOT EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=privacy_requests.id)`, cutoff); err != nil {
			return fmt.Errorf("delete retained user data request metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_reauthentication_proofs WHERE expires_at<=?`, now.Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("delete expired user reauthentication proofs: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("clean user data retention: %w", err)
	}
	return nil
}
