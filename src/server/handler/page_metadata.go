package handler

import (
	"net/http"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/routecontract"
)

// AccountPageMetadata returns metadata for rendered user, organization, billing,
// and custom-domain pages enabled by the current configuration.
func AccountPageMetadata(cfg *config.ServerConfig) []routecontract.PageMetadata {
	if cfg == nil || !cfg.Server.Users.Enabled {
		return nil
	}
	pages := []routecontract.PageMetadata{
		{Method: http.MethodGet, Path: "/users", Title: "Profile", Navigation: "user", Section: "profile", Exclude: true},
		{Method: http.MethodGet, Path: "/users/dashboard", Title: "Dashboard", Navigation: "user", Section: "dashboard", Exclude: true},
		{Method: http.MethodGet, Path: "/users/profile", Title: "Profile", Navigation: "user", Section: "profile", Exclude: true},
		{Method: http.MethodGet, Path: "/users/consents", Title: "preferences.cookie_categories", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/data/export", Title: "users.data_requests.title", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/data/requests/{request_id}", Title: "users.data_requests.status_page", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/data/requests/{request_id}/status", Title: "users.data_requests.status_page", Navigation: "public", Section: "privacy", Exclude: true},
		{Method: http.MethodGet, Path: "/users/settings", Title: "Settings", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/settings/privacy", Title: "users.settings_privacy.title", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/tokens", Title: "API Tokens", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/security", Title: "Security Settings", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/security/password", Title: "pages.change_password", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/security/sessions", Title: "pages.active_sessions", Navigation: "user", Section: "security"},
		{Method: http.MethodGet, Path: "/users/security/2fa", Title: "pages.two_factor_authentication", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/security/passkeys", Title: "pages.passkeys", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/security/recovery", Title: "pages.recovery_keys", Navigation: "user", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/users/settings/notifications", Title: "notifications.preferences_title", Navigation: "user", Section: "settings", Exclude: true},
		{Method: http.MethodGet, Path: "/users/notifications", Title: "notifications.title", Navigation: "user", Section: "notifications", Exclude: true},
		{Method: http.MethodGet, Path: "/users/urls/{code}", Title: "Manage link", Navigation: "user", Section: "links", Exclude: true},
		{Method: http.MethodGet, Path: "/users/urls/bulk", Title: "Bulk Import/Export", Navigation: "user", Section: "links", Exclude: true},
		{Method: http.MethodGet, Path: "/users/{username}", Title: "Profile", Navigation: "public", Section: "profile", Exclude: true},
	}
	if cfg.Server.Features.Billing.Enabled {
		pages = append(pages,
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/billing", Title: "Billing", Navigation: "user", Section: "billing", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/billing/invoices/{invoice_id}", Title: "Invoice", Navigation: "user", Section: "billing", Exclude: true},
		)
	}
	if cfg.Server.Features.CustomDomains.Enabled {
		pages = append(pages,
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains", Title: "users.domains.title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/add", Title: "users.domains.add_title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/{domain}", Title: "users.domains.detail_title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/{domain}/dns", Title: "users.domains.dns_title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/{domain}/ssl", Title: "users.domains.ssl_title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/{domain}/delete", Title: "users.domains.delete_page_title", Navigation: "user", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/users/domains/{domain}/verify", Title: "users.domains.ownership_verification", Navigation: "user", Section: "domains", Exclude: true},
		)
	}
	if cfg.Server.Orgs.Enabled {
		pages = append(pages,
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs", Title: "Organizations", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/new", Title: "Create Organization", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}", Title: "Organization dashboard", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/settings", Title: "Organization settings", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/tokens", Title: "users.org_tokens.title", Navigation: "organization", Section: "security", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/members", Title: "Organization members", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/members/invite", Title: "pages.invite_member", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/email", Title: "pages.org_email_title", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/email/verify/{token}", Title: "pages.org_email_verify_title", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/invite/accept/{token}", Title: "auth.invite_title", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/security/audit", Title: "Organization audit log", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/security", Title: "users.profile.security", Navigation: "organization", Section: "security", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/security/audit/export", Title: "org_audit.export", Navigation: "organization", Section: "organizations", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/security/sessions", Title: "pages.active_sessions", Navigation: "organization", Section: "security", Exclude: true},
		)
	}
	if cfg.Server.Orgs.Enabled && cfg.Server.Features.CustomDomains.Enabled {
		pages = append(pages,
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains", Title: "users.domains.org_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/add", Title: "users.domains.add_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}", Title: "users.domains.detail_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/dns", Title: "users.domains.dns_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/ssl", Title: "users.domains.ssl_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/delete", Title: "users.domains.delete_page_title", Navigation: "organization", Section: "domains", Exclude: true},
			routecontract.PageMetadata{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/verify", Title: "users.domains.ownership_verification", Navigation: "organization", Section: "domains", Exclude: true},
		)
	}
	return pages
}
