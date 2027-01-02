package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"github.com/webappsgo/caslink/src/server/validate"
)

// OrgSummary is the view model for each row in the org list.
type OrgSummary struct {
	Name        string
	Slug        string
	MemberCount int
	Role        string
}

type orgAPIListItem struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	OwnerID     int64     `json:"owner_id"`
	Role        string    `json:"role"`
	MemberCount int       `json:"member_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// OrgView is the view model for a single organization.
type OrgView struct {
	Name        string
	Slug        string
	Description string
	Website     string
	Location    string
	Visibility  string
	DefaultRole string
	Require2FA  bool
}

// OrgStats holds aggregate statistics for the org dashboard.
type OrgStats struct {
	TotalLinks  int
	TotalClicks int
	MemberCount int
}

// RecentLink is a single row in the dashboard recent-links table.
type RecentLink struct {
	Code        string
	Destination string
	Clicks      int
	CreatedAt   time.Time
}

// OrgMemberView is a single row in the members table.
type OrgMemberView struct {
	MemberID int64
	UserID   int64
	Username string
	Role     string
	JoinedAt string
}

// OrgHandler handles organization operations.
type OrgHandler struct {
	orgService          *service.OrgService
	tokenService        *service.TokenService
	authService         *service.AuthService
	inviteService       *service.InviteService
	urlService          *service.URLService
	analyticsService    *service.AnalyticsService
	notificationService *service.NotificationService
	emailService        organizationInviteEmailer
	orgEmailVerifier    organizationEmailVerifier
	renderer            *tmpl.Renderer
	config              *config.ServerConfig
	auditService        *service.OrgAuditService
}

type organizationInviteEmailer interface {
	SendOrganizationInvite(email, organization, role, inviteURL, expiresAt string) error
}

// SetOrgAuditService attaches the append-only, organization-isolated audit store.
func (h *OrgHandler) SetOrgAuditService(audit *service.OrgAuditService) { h.auditService = audit }

func (h *OrgHandler) SetTokenService(tokens *service.TokenService) { h.tokenService = tokens }

func (h *OrgHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

func (h *OrgHandler) SetEmailService(email organizationInviteEmailer) { h.emailService = email }

func (h *OrgHandler) emailVerificationIsRequired() bool {
	if h.config == nil || !h.config.Server.Users.Registration.RequireEmailVerification {
		return false
	}
	mailer, ok := h.emailService.(interface{ SMTPConfigured() bool })
	return ok && mailer.SMTPConfigured()
}

func (h *OrgHandler) pageData(r *http.Request, title string, user *service.User) tmpl.Data {
	return notificationPageData(h.config, r, title, user, h.notificationService)
}

// SetURLServices attaches the organization-owned link and analytics services.
func (h *OrgHandler) SetURLServices(urls *service.URLService, analytics *service.AnalyticsService) {
	h.urlService, h.analyticsService = urls, analytics
}

// NewOrgHandler creates a new organization handler.
func NewOrgHandler(orgService *service.OrgService, authService *service.AuthService, inviteService *service.InviteService, renderer *tmpl.Renderer, cfg *config.ServerConfig) *OrgHandler {
	return &OrgHandler{
		orgService:    orgService,
		authService:   authService,
		inviteService: inviteService,
		renderer:      renderer,
		config:        cfg,
	}
}

// ListOrgs renders the list of the user's organizations.
func (h *OrgHandler) ListOrgs(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	orgs, err := h.orgService.GetUserOrganizationsWithSummary(ctx, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}

	summaries := make([]OrgSummary, 0, len(orgs))
	for _, o := range orgs {
		summaries = append(summaries, OrgSummary{
			Name:        o.Name,
			Slug:        o.Slug,
			MemberCount: o.MemberCount,
			Role:        o.Role,
		})
	}

	data := struct {
		tmpl.Data
		Orgs []OrgSummary
	}{
		Data: h.pageData(r, "Organizations", user),
		Orgs: summaries,
	}

	h.renderer.Render(w, "template/org/list.tmpl", data)
}

// APIOrgAudit lists organization audit events for an owner or admin member.
func (h *OrgHandler) APIOrgAudit(w http.ResponseWriter, r *http.Request) {
	org, _, ok := h.orgAuditAccess(w, r, false)
	if !ok {
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	filter, valid := parseOrgAuditFilter(r)
	if !valid {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_org_audit.invalid_filter"))
		return
	}
	events, total, err := h.auditService.ListFiltered(r.Context(), org.ID, page, limit, filter)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_org_audit.load_failed"))
		return
	}
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 250 {
		limit = 50
	}
	_ = writeIndentedJSON(w, http.StatusOK, APIResponse{OK: true, Data: events, Pagination: NewPagination(page, limit, total)})
}

func (h *OrgHandler) orgAuditAccess(w http.ResponseWriter, r *http.Request, ownerOnly bool) (service.Organization, int64, bool) {
	rec, ok := getBearerFromRequest(r)
	if !ok || rec == nil || !strings.EqualFold(rec.OwnerType, "user") {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "admin_org_audit.access_requires_user_token"))
		return service.Organization{}, 0, false
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return service.Organization{}, 0, false
	}
	member, role, err := h.orgService.IsMember(r.Context(), org.ID, rec.OwnerID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_org_audit.access_check_failed"))
		return service.Organization{}, 0, false
	}
	if !member || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "admin_org_audit.permission_required"))
		return service.Organization{}, 0, false
	}
	if ownerOnly && role != "owner" {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "admin_org_audit.owner_required"))
		return service.Organization{}, 0, false
	}
	if h.auditService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_org_audit.service_unavailable"))
		return service.Organization{}, 0, false
	}
	return *org, rec.OwnerID, true
}

func parseOrgAuditFilter(r *http.Request) (service.OrgAuditFilter, bool) {
	f := service.OrgAuditFilter{Action: r.FormValue("event_type"), Target: r.FormValue("target"), Search: r.FormValue("search")}
	if actor := r.FormValue("actor"); actor != "" {
		id, err := strconv.ParseInt(actor, 10, 64)
		if err != nil || id < 1 {
			return f, false
		}
		f.ActorID = id
	}
	if from := r.FormValue("from"); from != "" {
		t, err := time.Parse(time.RFC3339, from)
		if err != nil {
			t, err = time.Parse("2006-01-02", from)
		}
		if err != nil {
			return f, false
		}
		f.From = t
	}
	if to := r.FormValue("to"); to != "" {
		t, err := time.Parse(time.RFC3339, to)
		if err != nil {
			t, err = time.Parse("2006-01-02", to)
		}
		if err != nil {
			return f, false
		}
		f.To = t.Add(time.Second)
	}
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return f, false
	}
	if len(f.Action) > 128 || len(f.Target) > 512 || len(f.Search) > 256 {
		return f, false
	}
	return f, true
}

// APIOrgAuditExport creates a short-lived JSON, CSV, or PDF audit snapshot.
func (h *OrgHandler) APIOrgAuditExport(w http.ResponseWriter, r *http.Request) {
	org, actor, ok := h.orgAuditAccess(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Format    string `json:"format"`
		From      string `json:"from"`
		To        string `json:"to"`
		EventType string `json:"event_type"`
		Actor     string `json:"actor"`
		Target    string `json:"target"`
		Search    string `json:"search"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid export request")
		return
	}
	q := r.URL.Query()
	q.Set("from", req.From)
	q.Set("to", req.To)
	q.Set("event_type", req.EventType)
	q.Set("actor", req.Actor)
	q.Set("target", req.Target)
	q.Set("search", req.Search)
	r.URL.RawQuery = q.Encode()
	filter, valid := parseOrgAuditFilter(r)
	if !valid {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_org_audit.invalid_filter"))
		return
	}
	export, err := h.auditService.CreateExport(r.Context(), org.ID, org.Slug, actor, req.Format, filter)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_org_audit.export_failed"))
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]any{"export_id": export.ID, "download_url": "/api/" + h.config.Server.ResolvedAPIVersion() + "/orgs/" + org.Slug + "/security/audit/export/" + export.ID, "expires_in_seconds": 86400})
}

// APIGetOrgAuditExport downloads an organization-owned audit snapshot.
func (h *OrgHandler) APIGetOrgAuditExport(w http.ResponseWriter, r *http.Request) {
	org, _, ok := h.orgAuditAccess(w, r, false)
	if !ok {
		return
	}
	exportID := chi.URLParam(r, "export_id")
	if exportID == "" {
		exportID = chi.URLParam(r, "id")
	}
	export, err := h.auditService.GetExport(r.Context(), org.ID, exportID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Audit export not found or expired")
		return
	}
	extension := "json"
	switch export.ContentType {
	case "text/csv; charset=utf-8":
		extension = "csv"
	case "application/pdf":
		extension = "pdf"
	}
	w.Header().Set("Content-Type", export.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="org-audit-%s.%s"`, org.Slug, extension))
	_, _ = w.Write(export.Body)
}

// APIOrgAuditRetention reads an organization's audit retention period.
func (h *OrgHandler) APIOrgAuditRetention(w http.ResponseWriter, r *http.Request) {
	org, _, ok := h.orgAuditAccess(w, r, r.Method == http.MethodPatch)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		days, err := h.auditService.RetentionDays(r.Context(), org.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_org_audit.retention_load_failed"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"retention_days": days, "minimum_days": 90})
		return
	}
	var req struct {
		RetentionDays int `json:"retention_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RetentionDays < 90 || req.RetentionDays > 3650 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin_org_audit.retention_range"))
		return
	}
	if err := h.auditService.SetRetentionDays(r.Context(), org.ID, req.RetentionDays); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_org_audit.retention_update_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"retention_days": req.RetentionDays})
}

type orgAuditPageData struct {
	tmpl.Data
	Org                                        OrgView
	Entries                                    []service.OrgAuditEntry
	Page, TotalPages, RetentionDays            int
	IsOwner                                    bool
	PreviousURL, NextURL                       string
	From, To, EventType, Actor, Target, Search string
}

type orgSecurityPageData struct {
	tmpl.Data
	Org OrgView
}

// OrgSecurityPage renders the organization security index for its managers.
func (h *OrgHandler) OrgSecurityPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.access_check_failed"), http.StatusInternalServerError)
		return
	}
	if role != "owner" && role != "admin" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	data := orgSecurityPageData{Data: h.pageData(r, i18n.Tr(r, "users.profile.security"), user), Org: OrgView{Name: org.Name, Slug: org.Slug}}
	h.renderer.Render(w, "template/org/security.tmpl", data)
}

// OrgAuditPage renders an organization's filtered audit log for authorized members.
func (h *OrgHandler) OrgAuditPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.access_check_failed"), http.StatusInternalServerError)
		return
	}
	if !member || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	if h.auditService == nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.service_unavailable"), http.StatusServiceUnavailable)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	filter, valid := parseOrgAuditFilter(r)
	if !valid {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_filter"), http.StatusBadRequest)
		return
	}
	entries, total, err := h.auditService.ListFiltered(r.Context(), org.ID, page, 50, filter)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.load_failed"), http.StatusInternalServerError)
		return
	}
	retention, err := h.auditService.RetentionDays(r.Context(), org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.retention_load_failed"), http.StatusInternalServerError)
		return
	}
	query := r.URL.Query()
	previousURL, nextURL := "", ""
	totalPages := (total + 49) / 50
	if page > 1 {
		query.Set("page", strconv.Itoa(page-1))
		previousURL = "?" + query.Encode()
	}
	if page < totalPages {
		query.Set("page", strconv.Itoa(page+1))
		nextURL = "?" + query.Encode()
	}
	title := "Organization audit log"
	if strings.HasSuffix(r.URL.Path, "/security/audit/export") {
		title = i18n.Tr(r, "org_audit.export")
	}
	data := orgAuditPageData{Data: h.pageData(r, title, user), Org: OrgView{Name: org.Name, Slug: org.Slug}, Entries: entries, Page: page, TotalPages: totalPages, RetentionDays: retention, IsOwner: role == "owner", PreviousURL: previousURL, NextURL: nextURL, From: r.URL.Query().Get("from"), To: r.URL.Query().Get("to"), EventType: filter.Action, Actor: r.URL.Query().Get("actor"), Target: filter.Target, Search: filter.Search}
	h.renderer.Render(w, "template/org/audit.tmpl", data)
}

// OrgAuditExportForm returns a form-requested audit export as a direct download.
func (h *OrgHandler) OrgAuditExportForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil || !member || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}
	if h.auditService == nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.service_unavailable"), http.StatusServiceUnavailable)
		return
	}
	filter, valid := parseOrgAuditFilter(r)
	if !valid {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_filter"), http.StatusBadRequest)
		return
	}
	format := r.FormValue("format")
	export, err := h.auditService.CreateExport(r.Context(), org.ID, org.Slug, user.ID, format, filter)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.export_failed"), http.StatusBadRequest)
		return
	}
	saved, err := h.auditService.GetExport(r.Context(), org.ID, export.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.export_load_failed"), http.StatusInternalServerError)
		return
	}
	ext := "json"
	switch format {
	case "csv":
		ext = "csv"
	case "pdf":
		ext = "pdf"
	}
	w.Header().Set("Content-Type", saved.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="org-audit-`+org.Slug+`.`+ext+`"`)
	_, _ = w.Write(saved.Body)
}

// OrgAuditRetentionForm updates the retention period through a no-JavaScript form.
func (h *OrgHandler) OrgAuditRetentionForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil || !member || role != "owner" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}
	days, err := strconv.Atoi(r.FormValue("retention_days"))
	if err != nil || days < 90 || days > 3650 {
		http.Error(w, i18n.Tr(r, "admin_org_audit.retention_range"), http.StatusUnprocessableEntity)
		return
	}
	if h.auditService == nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.load_failed"), http.StatusServiceUnavailable)
		return
	}
	if err := h.auditService.SetRetentionDays(r.Context(), org.ID, days); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.retention_update_failed"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/security/audit", http.StatusSeeOther)
}

// CreateOrgPage renders the create organization form.
func (h *OrgHandler) CreateOrgPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	data := struct {
		tmpl.Data
		OrgName        string
		OrgSlug        string
		OrgDescription string
		Invite         string
	}{
		Data:   h.pageData(r, "Create Organization", user),
		Invite: strings.TrimSpace(r.URL.Query().Get("invite")),
	}
	h.renderer.Render(w, "template/org/new.tmpl", data)
}

// hasValidCreationInvite reports whether the supplied plaintext token is a
// currently-consumable organization-creation invite (PART 35 invite mode). An
// empty token, an unconfigured invite service, or a mode that does not honor
// creation invites (admin_only, disabled) all return false.
func (h *OrgHandler) hasValidCreationInvite(r *http.Request, token string) bool {
	if token == "" || h.inviteService == nil {
		return false
	}
	if !h.config.Server.Orgs.OrgCreationInviteAllowed() {
		return false
	}
	_, err := h.inviteService.ValidateInvite(r.Context(), token, service.InviteKindOrgCreation)
	return err == nil
}

// creationBlockedReason applies the server-level org creation policy (PART 35):
// the creation mode gate (only "open" allows self-service creation, though a
// valid creation invite bypasses the mode gate under invite mode) and the
// per-user ownership limit (max_per_user, 0 = unlimited). The per-user limit is
// never bypassed by an invite. It returns a human-readable reason and HTTP
// status when creation must be refused, or an empty reason and 0 when the user
// may proceed.
func (h *OrgHandler) creationBlockedReason(ctx context.Context, userID int64, hasCreationInvite bool) (string, int) {
	orgCfg := h.config.Server.Orgs
	if !orgCfg.AuthenticatedCreationAllowed() && !hasCreationInvite {
		switch orgCfg.NormalizedCreationMode() {
		case "invite":
			return "Organization creation is invite-only. Use the creation invite issued by an administrator.", http.StatusForbidden
		case "admin_only":
			return "Organizations are created by an administrator. Contact your administrator to request one.", http.StatusForbidden
		default:
			return "Organization creation is currently disabled.", http.StatusForbidden
		}
	}
	if max := orgCfg.MaxPerUser; max > 0 {
		count, err := h.orgService.CountOwnedOrgs(ctx, userID)
		if err != nil {
			return "Unable to verify your organization limit. Please try again.", http.StatusInternalServerError
		}
		if count >= max {
			return fmt.Sprintf("You have reached the maximum of %d organizations.", max), http.StatusForbidden
		}
	}
	return "", 0
}

// CreateOrg handles organization creation (POST /orgs/new).
func (h *OrgHandler) CreateOrg(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}

	name := r.FormValue("name")
	slug := r.FormValue("slug")
	inviteToken := strings.TrimSpace(r.FormValue("invite"))
	hasInvite := h.hasValidCreationInvite(r, inviteToken)

	if reason, status := h.creationBlockedReason(r.Context(), user.ID, hasInvite); reason != "" {
		w.WriteHeader(status)
		h.renderNewOrgWithError(w, r, user, name, slug, inviteToken, reason)
		return
	}

	if len(name) < 3 || len(name) > 40 {
		h.renderNewOrgWithError(w, r, user, name, slug, inviteToken, "Organization name must be between 3 and 40 characters")
		return
	}

	if err := validate.ValidateOrgSlug(slug); err != nil {
		h.renderNewOrgWithError(w, r, user, name, slug, inviteToken, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.CreateOrganization(ctx, user.ID, name, slug)
	if err != nil {
		h.renderNewOrgWithError(w, r, user, name, slug, inviteToken, err.Error())
		return
	}

	// Consume the single-use creation invite only after the org exists, binding
	// it to the new owner (PART 35 invite mode).
	if hasInvite {
		_, _ = h.inviteService.ConsumeInvite(ctx, inviteToken, service.InviteKindOrgCreation, org.OwnerID)
	}

	http.Redirect(w, r, "/orgs/"+org.Slug+"/", http.StatusSeeOther)
}

func (h *OrgHandler) renderNewOrgWithError(w http.ResponseWriter, r *http.Request, user *service.User, name, slug, invite, errMsg string) {
	data := struct {
		tmpl.Data
		OrgName        string
		OrgSlug        string
		OrgDescription string
		Invite         string
	}{
		Data:    h.pageData(r, "Create Organization", user),
		OrgName: name,
		OrgSlug: slug,
		Invite:  invite,
	}
	data.Flash = &tmpl.Flash{Type: "danger", Message: errMsg}
	h.renderer.Render(w, "template/org/new.tmpl", data)
}

// OrgDashboard renders the organization dashboard.
func (h *OrgHandler) OrgDashboard(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	// PART 35 visibility: a private org is only visible to its members. A
	// non-member must get 404 (not 403) so the org's existence is not leaked.
	if canView, err := h.orgService.CanViewOrg(ctx, org, user.ID); err != nil || !canView {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	member, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.access_check_failed"), http.StatusInternalServerError)
		return
	}

	members, _ := h.orgService.GetOrgMembers(ctx, org.ID)
	recentLinks := make([]RecentLink, 0)
	totalLinks, totalClicks := 0, 0
	if h.urlService != nil {
		totalLinks, err = h.urlService.CountByOrg(ctx, org.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		urls, listErr := h.urlService.ListByOrgPage(ctx, org.ID, 10, 0)
		if listErr != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		if h.analyticsService != nil {
			stats, statsErr := h.analyticsService.GetOrgStats(ctx, org.ID)
			if statsErr != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			totalClicks = stats.TotalClicks
		}
		for _, item := range urls {
			row := RecentLink{Code: item.ShortCode, Destination: item.LongURL, CreatedAt: item.CreatedAt}
			if h.analyticsService != nil {
				stats, statsErr := h.analyticsService.GetURLStats(ctx, item.ShortCode)
				if statsErr != nil {
					http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
					return
				}
				row.Clicks = int(stats.TotalClicks)
			}
			recentLinks = append(recentLinks, row)
		}
	}

	data := struct {
		tmpl.Data
		Org         OrgView
		Stats       OrgStats
		RecentLinks []RecentLink
		CanManage   bool
	}{
		Data: h.pageData(r, org.Name+" — Dashboard", user),
		Org: OrgView{
			Name: org.Name,
			Slug: org.Slug,
		},
		Stats: OrgStats{
			TotalLinks: totalLinks, TotalClicks: totalClicks, MemberCount: len(members),
		},
		RecentLinks: recentLinks,
		CanManage:   member && (role == "owner" || role == "admin"),
	}
	if code := strings.TrimSpace(r.URL.Query().Get("created")); code != "" {
		lang := i18n.LangFromContext(r.Context())
		data.Flash = &tmpl.Flash{Type: "success", Message: i18n.Tf(lang, "pages.link_created", "code", code)}
	} else if r.URL.Query().Get("error") != "" {
		data.Flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.link_create_failed")}
	}

	h.renderer.Render(w, "template/org/dashboard.tmpl", data)
}

// OrgSettings renders the organization settings page.
func (h *OrgHandler) OrgSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")
	var flash *tmpl.Flash
	switch r.URL.Query().Get("status") {
	case "settings_saved":
		flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "admin_config.ui.settings_saved")}
	case "avatar_saved":
		flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "users.profile.org_avatar_saved")}
	}
	h.renderSettingsPage(w, r, user, slug, flash)
}

// renderSettingsPage loads the org for slug and renders the settings page,
// optionally with a one-shot flash. Shared by OrgSettings (GET) and
// OrgSettingsSave (POST). Only owners/admins reach the mutating POST path;
// the delete control in the danger zone is gated on IsOwner.
func (h *OrgHandler) renderSettingsPage(w http.ResponseWriter, r *http.Request, user *service.User, slug string, flash *tmpl.Flash) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	_, userRole, _ := h.orgService.IsMember(ctx, org.ID, user.ID)
	prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	members, err := h.orgService.GetMembersWithUsernames(ctx, org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	memberViews := make([]OrgMemberView, 0, len(members))
	for _, member := range members {
		if member.UserID != user.ID {
			memberViews = append(memberViews, OrgMemberView{MemberID: member.ID, UserID: member.UserID, Username: member.Username, Role: member.Role})
		}
	}

	data := struct {
		tmpl.Data
		Org           OrgView
		Members       []OrgMemberView
		IsOwner       bool
		CanManage     bool
		AvatarType    string
		AvatarURL     string
		AvatarPreview string
		AllowAvatar   bool
	}{
		Data: h.pageData(r, org.Name+" — Settings", user),
		Org: OrgView{
			Name:        org.Name,
			Slug:        org.Slug,
			Description: org.Description,
			Website:     org.Website,
			Location:    org.Location,
			Visibility:  org.Visibility,
			DefaultRole: prefs.DefaultMemberRole,
			Require2FA:  prefs.Require2FA,
		},
		Members:     memberViews,
		IsOwner:     userRole == "owner",
		CanManage:   userRole == "owner" || userRole == "admin",
		AllowAvatar: h.config != nil && h.config.Server.Users.Profile.AllowAvatar,
	}
	if settings, email, avatarOrg, err := h.orgService.GetOrganizationAvatar(ctx, slug); err == nil {
		data.AvatarType = settings.Type
		if settings.URL != nil {
			data.AvatarURL = *settings.URL
		}
		data.AvatarPreview = avatarURLsForRequest(r, settings, email, "org", avatarOrg.ID)["128"]
	}
	data.Flash = flash

	h.renderer.Render(w, "template/org/settings.tmpl", data)
}

// OrgSettingsSave handles POST /orgs/{slug}/settings — the General-settings
// update form and the Danger Zone delete, dispatched on the hidden "action"
// field. Update is allowed for owners and admins; delete is owner-only
// (PART 35 role permissions).
func (h *OrgHandler) OrgSettingsSave(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")

	if err := parseAvatarSettingsForm(w, r); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	_, userRole, _ := h.orgService.IsMember(ctx, org.ID, user.ID)
	if userRole != "owner" && userRole != "admin" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}

	action := r.FormValue("action")
	if strings.HasSuffix(r.URL.Path, "/delete") {
		action = "delete"
	} else if strings.HasSuffix(r.URL.Path, "/avatar") {
		action = "avatar"
	} else if strings.HasSuffix(r.URL.Path, "/avatar/reset") {
		action = "avatar"
		r.PostForm.Set("avatar_action", "reset")
	}
	switch action {
	case "avatar":
		if err := h.updateOrgAvatarFromForm(w, r, org); err != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.profile.org_avatar_save_failed")})
			return
		}
		http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/settings?status=avatar_saved", http.StatusSeeOther)
		return
	case "delete":
		if userRole != "owner" {
			http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
			return
		}
		if r.FormValue("confirm") != org.Slug && r.FormValue("confirm_slug") != org.Slug {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: "Confirmation text did not match the organization slug."})
			return
		}
		members, membersErr := h.orgService.GetMembersWithUsernames(ctx, org.ID)
		if membersErr != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: membersErr.Error()})
			return
		}
		if err := h.orgService.DeleteOrganization(ctx, org.ID); err != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: err.Error()})
			return
		}
		if h.auditService != nil {
			if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.deleted", "org:"+org.Slug, fmt.Sprintf("slug=%s;deleted_by=%d;member_count=%d", org.Slug, user.ID, len(members))); err != nil {
				h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: "Organization deleted, but the audit event could not be recorded."})
				return
			}
		}
		http.Redirect(w, r, "/orgs", http.StatusSeeOther)
		return

	case "update":
		defaultRole := strings.TrimSpace(r.FormValue("default_member_role"))
		if defaultRole == "" {
			defaultRole = "member"
		}
		require2FA := r.FormValue("require_2fa") == "on"
		oldPrefs, prefErr := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
		if prefErr != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: prefErr.Error()})
			return
		}
		update := service.OrgProfileUpdate{
			Name:        r.FormValue("name"),
			Description: r.FormValue("description"),
			Website:     r.FormValue("website"),
			Location:    r.FormValue("location"),
			Visibility:  r.FormValue("visibility"),
		}
		changed := changedOrgProfileKeys(org, update)
		err := h.orgService.UpdateOrganization(ctx, org.ID, update)
		if err != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: err.Error()})
			return
		}
		if err := h.orgService.UpdateOrgPreferences(ctx, org.ID, defaultRole, require2FA); err != nil {
			h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: err.Error()})
			return
		}
		if defaultRole != oldPrefs.DefaultMemberRole {
			changed = append(changed, "default_member_role")
		}
		if require2FA != oldPrefs.Require2FA {
			changed = append(changed, "require_2fa")
		}
		if h.auditService != nil {
			if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.settings_updated", "org:"+org.Slug, "changed_keys="+strings.Join(changed, ",")+fmt.Sprintf(";changed_by=%d", user.ID)); err != nil {
				h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: "Settings changed, but the audit event could not be recorded."})
				return
			}
		}
		http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/settings?status=settings_saved", http.StatusSeeOther)
		return

	default:
		h.renderSettingsPage(w, r, user, slug, &tmpl.Flash{Type: "danger", Message: "Unknown action."})
	}
}

// OrgDeleteAction handles the dedicated organization deletion form.
func (h *OrgHandler) OrgDeleteAction(w http.ResponseWriter, r *http.Request) {
	h.OrgSettingsSave(w, r)
}

// OrgMemberRoleAction handles a member role update addressed by membership ID.
func (h *OrgHandler) OrgMemberRoleAction(w http.ResponseWriter, r *http.Request) {
	h.OrgMembersAction(w, r)
}

// OrgMemberRemoveAction handles a member removal addressed by membership ID.
func (h *OrgHandler) OrgMemberRemoveAction(w http.ResponseWriter, r *http.Request) {
	h.OrgMembersAction(w, r)
}

// OrgMembers renders the organization members page.
func (h *OrgHandler) OrgMembers(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")
	var flash *tmpl.Flash
	switch r.URL.Query().Get("status") {
	case "member_removed":
		flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "pages.member_removed")}
	case "role_updated":
		flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "pages.role_updated")}
	case "invite_created":
		flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.invitation_created")}
	case "invite_unavailable":
		flash = &tmpl.Flash{Type: "warn", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.invitation_unavailable")}
	case "invite_duplicate":
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.invitation_duplicate")}
	case "invite_invalid":
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.member_role_invalid")}
	case "invite_email_invalid":
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.invite_email_required")}
	case "invite_forbidden":
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.only_owner_add_admin")}
	case "invite_audit_failed", "invite_failed":
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.invitation_failed")}
	}
	h.renderMembersPage(w, r, user, slug, flash)
}

// OrgMemberInvitePage renders the organization email invitation form.
func (h *OrgHandler) OrgMemberInvitePage(w http.ResponseWriter, r *http.Request) {
	h.renderOrgMemberInvitePage(w, r, nil)
}

func (h *OrgHandler) renderOrgMemberInvitePage(w http.ResponseWriter, r *http.Request, flash *tmpl.Flash) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if role == "admin" && !prefs.AllowInvites {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}

	data := struct {
		tmpl.Data
		Org            OrgView
		CanGrantAdmin  bool
		DefaultRole    string
		ExpirationDays int
		Flash          *tmpl.Flash
	}{
		Data:           h.pageData(r, org.Name+" — "+i18n.T(i18n.LangFromContext(r.Context()), "pages.invite_member"), user),
		Org:            OrgView{Name: org.Name, Slug: org.Slug},
		CanGrantAdmin:  role == "owner",
		DefaultRole:    prefs.DefaultMemberRole,
		ExpirationDays: h.config.Server.Orgs.Invites.ExpirationDays,
		Flash:          flash,
	}
	h.renderer.Render(w, "template/org/invite.tmpl", data)
}

// OrgMemberInviteAction creates a pending email invitation. Membership is
// created only when the invited user accepts it.
func (h *OrgHandler) OrgMemberInviteAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}
	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if role == "admin" && !prefs.AllowInvites {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if validate.ValidateEmail(email) == nil {
		roleValue := strings.TrimSpace(r.FormValue("role"))
		if roleValue == "" {
			roleValue = prefs.DefaultMemberRole
		}
		inviteRole, validRole := parseInviteRole(roleValue)
		if !validRole {
			h.redirectOrgMembers(w, r, slug, "invite_invalid")
			return
		}
		if inviteRole == "admin" && role != "owner" {
			h.redirectOrgMembers(w, r, slug, "invite_forbidden")
			return
		}
		inviteTTL := h.config.Server.Orgs.Invites.Duration()
		if rawDays := strings.TrimSpace(r.FormValue("expires_in_days")); rawDays != "" {
			days, parseErr := strconv.Atoi(rawDays)
			if parseErr != nil || (days != 1 && days != 7 && days != 14 && days != 30) {
				h.redirectOrgMembers(w, r, slug, "invite_invalid")
				return
			}
			inviteTTL = time.Duration(days) * 24 * time.Hour
		}
		plaintext, invitation, createErr := h.inviteService.CreateInvite(ctx, service.CreateInviteParams{
			Kind: service.InviteKindOrgMembership, Email: email, OrgID: org.ID,
			Role: inviteRole, CreatedBy: user.ID,
			TTL: inviteTTL,
		})
		if createErr != nil {
			if errors.Is(createErr, service.ErrInviteAlreadyActive) {
				h.redirectOrgMembers(w, r, slug, "invite_duplicate")
			} else {
				h.redirectOrgMembers(w, r, slug, "invite_failed")
			}
			return
		} else {
			acceptURL := requestBaseURL(r, h.config) + "/orgs/invite/accept/" + url.PathEscape(plaintext)
			deliveryErr := errors.New("public invite URL or SMTP delivery is unavailable")
			if parsed, parseErr := url.Parse(acceptURL); parseErr == nil && parsed.IsAbs() && parsed.Host != "" && h.emailService != nil {
				deliveryErr = h.emailService.SendOrganizationInvite(email, org.Name, inviteRole, acceptURL, invitation.ExpiresAt.UTC().Format(time.RFC3339))
			}
			if deliveryErr != nil {
				if discardErr := h.inviteService.DiscardUnsentOrgInvite(ctx, invitation.ID); discardErr != nil {
					h.redirectOrgMembers(w, r, slug, "invite_failed")
				} else {
					h.redirectOrgMembers(w, r, slug, "invite_unavailable")
				}
				return
			} else {
				if h.auditService != nil {
					if auditErr := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_invited", maskOrgAuditEmail(email), "role="+inviteRole+fmt.Sprintf(";invited_by=%d", user.ID)); auditErr != nil {
						h.redirectOrgMembers(w, r, slug, "invite_audit_failed")
						return
					}
				}
				h.redirectOrgMembers(w, r, slug, "invite_created")
				return
			}
		}
	}
	h.redirectOrgMembers(w, r, slug, "invite_email_invalid")
}

func (h *OrgHandler) redirectOrgMembers(w http.ResponseWriter, r *http.Request, slug, status string) {
	http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/members?status="+url.QueryEscape(status), http.StatusSeeOther)
}

// OrgMemberLeaveAction handles the session-authenticated member leave form.
func (h *OrgHandler) OrgMemberLeaveAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	isMember, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	if role == "owner" {
		http.Error(w, "The organization owner must transfer ownership before leaving.", http.StatusConflict)
		return
	}
	if err := h.orgService.RemoveMember(ctx, org.ID, user.ID); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_left", strconv.FormatInt(user.ID, 10), ""); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/members", http.StatusSeeOther)
}

// OrgTransferOwnershipAction handles the owner-only Danger Zone form.
func (h *OrgHandler) OrgTransferOwnershipAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}
	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	if org.OwnerID != user.ID {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	if strings.TrimSpace(r.FormValue("confirm")) != org.Slug {
		http.Error(w, "Organization slug confirmation does not match.", http.StatusBadRequest)
		return
	}
	if err := h.authService.VerifyPassword(user.ID, r.FormValue("password")); err != nil {
		http.Error(w, "Current password is incorrect.", http.StatusUnauthorized)
		return
	}
	memberID, err := strconv.ParseInt(r.FormValue("member_id"), 10, 64)
	if err != nil || memberID < 1 {
		http.Error(w, "A valid organization member is required.", http.StatusBadRequest)
		return
	}
	if err := h.orgService.TransferOwnership(ctx, org.ID, user.ID, memberID); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.ownership_transferred", strconv.FormatInt(memberID, 10), fmt.Sprintf("old_owner=%d;new_owner=%d", user.ID, memberID)); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/settings", http.StatusSeeOther)
}

// renderMembersPage loads the organization + members for slug and renders
// the members page, optionally with a one-shot flash message. Shared by
// OrgMembers (GET) and OrgMembersAction (POST, after performing an action).
func (h *OrgHandler) renderMembersPage(w http.ResponseWriter, r *http.Request, user *service.User, slug string, flash *tmpl.Flash) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	members, err := h.orgService.GetMembersWithUsernames(ctx, org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}

	_, userRole, _ := h.orgService.IsMember(ctx, org.ID, user.ID)
	isAdminOrOwner := userRole == "admin" || userRole == "owner"

	memberViews := make([]OrgMemberView, 0, len(members))
	for _, m := range members {
		memberViews = append(memberViews, OrgMemberView{
			MemberID: m.ID,
			UserID:   m.UserID,
			Username: m.Username,
			Role:     m.Role,
			JoinedAt: m.JoinedAt.Format("2006-01-02"),
		})
	}

	data := struct {
		tmpl.Data
		Org            OrgView
		Members        []OrgMemberView
		IsAdminOrOwner bool
		IsOwner        bool
	}{
		Data: h.pageData(r, org.Name+" — Members", user),
		Org: OrgView{
			Name: org.Name,
			Slug: org.Slug,
		},
		Members:        memberViews,
		IsAdminOrOwner: isAdminOrOwner,
		IsOwner:        userRole == "owner",
	}
	data.Flash = flash

	h.renderer.Render(w, "template/org/members.tmpl", data)
}

// OrgMembersAction handles POST /orgs/{slug}/members — member management
// actions (remove / change_role / add_existing) per AI.md PART 35. Only org
// admins/owners may perform these actions; the result is a re-render of the
// members page with a flash message (the app has no cross-redirect flash
// persistence, so we render directly rather than redirect-after-post).
func (h *OrgHandler) OrgMembersAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	slug := chi.URLParam(r, "slug")

	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_form"), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	_, userRole, _ := h.orgService.IsMember(ctx, org.ID, user.ID)
	if userRole != "admin" && userRole != "owner" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}

	action := r.FormValue("action")
	memberID := chi.URLParam(r, "memberID")
	memberUserID := ""
	if memberID != "" {
		id, parseErr := strconv.ParseInt(memberID, 10, 64)
		if parseErr != nil || id < 1 {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		members, membersErr := h.orgService.GetMembersWithUsernames(ctx, org.ID)
		if membersErr != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		for _, member := range members {
			if member.ID == id {
				memberUserID = strconv.FormatInt(member.UserID, 10)
				break
			}
		}
		if memberUserID == "" {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/role") {
			action = "change_role"
		} else {
			action = "remove"
		}
	}
	var flash *tmpl.Flash

	switch action {
	case "remove":
		targetValue := r.FormValue("user_id")
		if memberID != "" {
			targetValue = memberUserID
		}
		targetID, err := strconv.ParseInt(targetValue, 10, 64)
		if err != nil {
			flash = &tmpl.Flash{Type: "danger", Message: "Invalid member"}
			break
		}
		if err := h.orgService.RemoveMember(ctx, org.ID, targetID); err != nil {
			flash = &tmpl.Flash{Type: "danger", Message: err.Error()}
		} else {
			flash = &tmpl.Flash{Type: "success", Message: "Member removed"}
			if h.auditService != nil {
				if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_removed", strconv.FormatInt(targetID, 10), fmt.Sprintf("removed_by=%d", user.ID)); err != nil {
					flash = &tmpl.Flash{Type: "danger", Message: "Member removed, but the audit event could not be recorded."}
				}
			}
		}

	case "change_role":
		targetValue := r.FormValue("user_id")
		if memberID != "" {
			targetValue = memberUserID
		}
		targetID, err := strconv.ParseInt(targetValue, 10, 64)
		if err != nil {
			flash = &tmpl.Flash{Type: "danger", Message: "Invalid member"}
			break
		}
		newRole := r.FormValue("role")
		_, oldRole, _ := h.orgService.IsMember(ctx, org.ID, targetID)
		if err := h.orgService.ChangeMemberRole(ctx, org.ID, targetID, newRole); err != nil {
			flash = &tmpl.Flash{Type: "danger", Message: err.Error()}
		} else {
			flash = &tmpl.Flash{Type: "success", Message: "Role updated"}
			if h.auditService != nil {
				if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.role_changed", strconv.FormatInt(targetID, 10), fmt.Sprintf("old_role=%s;new_role=%s;changed_by=%d", oldRole, newRole, user.ID)); err != nil {
					flash = &tmpl.Flash{Type: "danger", Message: "Role updated, but the audit event could not be recorded."}
				}
			}
		}

	case "add_existing":
		targetID, parseErr := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
		role := r.FormValue("role")
		if role == "" {
			role = "member"
		}
		switch {
		case parseErr != nil || targetID < 1:
			flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.user_id_required")}
		case role != "member" && role != "admin":
			flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.member_role_invalid")}
		case role == "admin" && userRole != "owner":
			flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.only_owner_add_admin")}
		default:
			_, addErr := h.orgService.AddActiveMember(ctx, org.ID, targetID, role, h.emailVerificationIsRequired())
			if errors.Is(addErr, service.ErrMemberAccountUnavailable) {
				flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.active_user_not_found")}
			} else if errors.Is(addErr, service.ErrAlreadyMember) {
				flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.already_org_member")}
			} else if addErr != nil {
				flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.add_member_failed")}
			} else {
				flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.org_member_added")}
				if h.auditService != nil {
					if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_joined", strconv.FormatInt(targetID, 10), fmt.Sprintf("role=%s;join_method=direct", role)); err != nil {
						flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "pages.org_member_audit_failed")}
					}
				}
			}
		}

	default:
		flash = &tmpl.Flash{Type: "danger", Message: "Unknown action"}
	}
	if memberID != "" && flash != nil && flash.Type == "success" {
		status := "member_removed"
		if action == "change_role" {
			status = "role_updated"
		}
		http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/members?status="+status, http.StatusSeeOther)
		return
	}
	h.renderMembersPage(w, r, user, slug, flash)
}

func changedOrgProfileKeys(org *service.Organization, update service.OrgProfileUpdate) []string {
	changed := make([]string, 0, 5)
	if org.Name != update.Name {
		changed = append(changed, "name")
	}
	if org.Description != update.Description {
		changed = append(changed, "description")
	}
	if org.Website != update.Website {
		changed = append(changed, "website")
	}
	if org.Location != update.Location {
		changed = append(changed, "location")
	}
	if org.Visibility != update.Visibility {
		changed = append(changed, "visibility")
	}
	return changed
}

func maskOrgAuditEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return "***"
	}
	local := parts[0]
	if len(local) < 2 {
		local = "*"
	} else {
		local = local[:1] + "***"
	}
	return local + "@" + parts[1]
}

func partialOrgAuditTokenID(id int64) string {
	value := strconv.FormatInt(id, 10)
	if len(value) > 4 {
		value = value[len(value)-4:]
	}
	return "token:…" + value
}

// parseInviteRole accepts only the assignable organization roles. Ownership
// is never granted by invite — it is transferred explicitly.
func parseInviteRole(role string) (string, bool) {
	switch strings.TrimSpace(role) {
	case "", "member":
		return "member", true
	case "admin":
		return "admin", true
	default:
		return "", false
	}
}

// requestBaseURL derives a trusted public base URL for shareable links.
func requestBaseURL(r *http.Request, cfg *config.ServerConfig) string {
	scheme := config.RequestProto(r)
	baseURL := ""
	if cfg != nil {
		baseURL = cfg.Server.BaseURL
	}
	listenPort := 0
	if cfg != nil {
		listenPort = cfg.Server.EffectivePortForProto(scheme)
	}
	host := config.RequestAuthorityConfigured(r, cfg, listenPort)
	if host == "" {
		return ""
	}
	return scheme + "://" + host + strings.TrimRight(config.RequestBaseURL(r, baseURL), "/")
}

// OrgAcceptInvite validates an organization invitation and renders its
// confirmation form without consuming the token.
func (h *OrgHandler) OrgAcceptInvite(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	token := chi.URLParam(r, "token")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	inv, err := h.inviteService.ValidateInvite(ctx, token, service.InviteKindOrgMembership)
	if err != nil {
		writeOrgInviteError(w, r, err)
		return
	}
	org, err := h.orgService.GetOrganizationByID(ctx, inv.OrgID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := struct {
		tmpl.Data
		OrgName string
		Role    string
		Action  string
	}{
		Data:    h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "auth.invite_title"), user),
		OrgName: org.Name, Role: inv.Role, Action: r.URL.Path,
	}
	data.CSRFToken = csrfTokenFromRequest(r)
	h.renderer.Render(w, "template/org/invite_accept.tmpl", data)
}

// OrgAcceptInviteAction atomically consumes a valid invitation after the
// authenticated user confirms the CSRF-protected form.
func (h *OrgHandler) OrgAcceptInviteAction(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil || r.PostFormValue("confirm") != "accept" {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	token := chi.URLParam(r, "token")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	inv, err := h.inviteService.AcceptOrgInvite(ctx, token, user.ID, user.Email)
	if err != nil {
		writeOrgInviteError(w, r, err)
		return
	}
	org, err := h.orgService.GetOrganizationByID(ctx, inv.OrgID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_joined", strconv.FormatInt(user.ID, 10), fmt.Sprintf("role=%s;join_method=invite", inv.Role)); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/orgs/"+org.Slug, http.StatusSeeOther)
}

func writeOrgInviteError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, service.ErrInviteAlreadyMember) {
		http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		return
	}
	if errors.Is(err, service.ErrInviteEmailMismatch) {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	if errors.Is(err, service.ErrInviteInvalid) || errors.Is(err, service.ErrInviteKindMismatch) || errors.Is(err, service.ErrInviteExpired) || errors.Is(err, service.ErrInviteUsed) || errors.Is(err, service.ErrInviteRevoked) {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
}

// APICreateOrgInvite issues an org-membership invite link. Owner/admin only.
func (h *OrgHandler) APICreateOrgInvite(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	_, actorRole, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to check organization membership")
		return
	}
	if actorRole != "admin" && actorRole != "owner" {
		respondError(w, http.StatusForbidden, "Only owners and admins may invite members")
		return
	}
	prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Unable to load organization preferences")
		return
	}
	if actorRole == "admin" && !prefs.AllowInvites {
		respondError(w, http.StatusForbidden, "Organization administrators may not invite members")
		return
	}

	var req struct {
		Email     string     `json:"email"`
		Role      string     `json:"role"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid invite request")
		return
	}
	now := time.Now().UTC()
	if req.ExpiresAt != nil {
		_, offset := req.ExpiresAt.Zone()
		if offset != 0 || !req.ExpiresAt.After(now) || req.ExpiresAt.After(now.Add(30*24*time.Hour)) {
			respondError(w, http.StatusBadRequest, "Invite expiry must be a future UTC timestamp no more than 30 days away")
			return
		}
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" {
		respondError(w, http.StatusBadRequest, "Email is required")
		return
	}
	if validate.ValidateEmail(email) != nil {
		respondError(w, http.StatusBadRequest, "Email is invalid")
		return
	}
	inviteRole, validRole := parseInviteRole(req.Role)
	if !validRole {
		respondError(w, http.StatusBadRequest, "Role must be member or admin")
		return
	}
	if inviteRole == "admin" && actorRole != "owner" {
		respondError(w, http.StatusForbidden, "Only the organization owner may invite an admin")
		return
	}

	inviteTTL := h.config.Server.Orgs.Invites.Duration()
	plaintext, inv, err := h.inviteService.CreateInvite(ctx, service.CreateInviteParams{
		Kind:      service.InviteKindOrgMembership,
		Email:     email,
		OrgID:     org.ID,
		Role:      inviteRole,
		CreatedBy: user.ID,
		TTL:       inviteTTL,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		if errors.Is(err, service.ErrInviteAlreadyActive) {
			respondError(w, http.StatusConflict, "An active invitation already exists for this email")
			return
		}
		respondError(w, http.StatusInternalServerError, "Failed to create invite")
		return
	}
	acceptURL := requestBaseURL(r, h.config) + "/orgs/invite/accept/" + url.PathEscape(plaintext)
	deliveryErr := errors.New("public invite URL or SMTP delivery is unavailable")
	if parsed, parseErr := url.Parse(acceptURL); parseErr == nil && parsed.IsAbs() && parsed.Host != "" && h.emailService != nil {
		deliveryErr = h.emailService.SendOrganizationInvite(email, org.Name, inviteRole, acceptURL, inv.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if deliveryErr != nil {
		if err := h.inviteService.DiscardUnsentOrgInvite(ctx, inv.ID); err != nil {
			respondError(w, http.StatusInternalServerError, "INVITE_CLEANUP_FAILED")
			return
		}
		respondErrorCode(w, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email could not be delivered")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_invited", maskOrgAuditEmail(email), "role="+inviteRole+fmt.Sprintf(";invited_by=%d", user.ID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Invite created but audit event could not be recorded")
			return
		}
	}

	respondJSON(w, http.StatusCreated, map[string]any{
		"id":         inv.ID,
		"email":      inv.Email,
		"role":       inv.Role,
		"expires_at": inv.ExpiresAt.UTC().Format(time.RFC3339),
		"status":     "pending",
		"delivery":   "sent",
	})
}

// APIListOrgInvites lists pending org-membership invites. Owner/admin only.
func (h *OrgHandler) APIListOrgInvites(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if _, role, _ := h.orgService.IsMember(ctx, org.ID, user.ID); role != "admin" && role != "owner" {
		respondError(w, http.StatusForbidden, "Only owners and admins may view invites")
		return
	}

	invites, err := h.inviteService.ListInvitesByKind(ctx, service.InviteKindOrgMembership, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load invites")
		return
	}

	list := make([]map[string]any, 0, len(invites))
	for _, inv := range invites {
		list = append(list, map[string]any{
			"id":         inv.ID,
			"email":      inv.Email,
			"role":       inv.Role,
			"created_at": inv.CreatedAt.Unix(),
			"expires_at": inv.ExpiresAt.Unix(),
			"use_count":  inv.UseCount,
			"max_uses":   inv.MaxUses,
		})
	}
	respondJSON(w, http.StatusOK, list)
}

// APIRevokeOrgInvite revokes a pending org-membership invite. Owner/admin only.
func (h *OrgHandler) APIRevokeOrgInvite(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	inviteID, err := strconv.ParseInt(chi.URLParam(r, "inviteID"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid invite id")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if _, role, _ := h.orgService.IsMember(ctx, org.ID, user.ID); role != "admin" && role != "owner" {
		respondError(w, http.StatusForbidden, "Only owners and admins may revoke invites")
		return
	}

	// Confirm the invite belongs to this org before revoking (avoid cross-org
	// revocation by id).
	invites, err := h.inviteService.ListInvitesByKind(ctx, service.InviteKindOrgMembership, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load invites")
		return
	}
	found := false
	for _, inv := range invites {
		if inv.ID == inviteID {
			found = true
			break
		}
	}
	if !found {
		respondError(w, http.StatusNotFound, "Invite not found")
		return
	}

	if err := h.inviteService.RevokeInvite(ctx, inviteID); err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to revoke invite")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.invite_revoked", fmt.Sprintf("invite:%d", inviteID), ""); err != nil {
			respondError(w, http.StatusInternalServerError, "Invite revoked but audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"id": inviteID, "revoked": true})
}

// APIListOrgs returns the user's organizations as JSON.
func (h *OrgHandler) APIListOrgs(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	orgs, err := h.orgService.GetUserOrganizationsWithSummary(ctx, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load organizations")
		return
	}

	items := make([]orgAPIListItem, 0, len(orgs))
	for _, org := range orgs {
		items = append(items, orgAPIListItem{
			ID: org.ID, Name: org.Name, Slug: org.Slug, OwnerID: org.OwnerID,
			Role: org.Role, MemberCount: org.MemberCount, CreatedAt: org.CreatedAt, UpdatedAt: org.UpdatedAt,
		})
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"organizations": items})
}

// APICreateOrg creates an organization and returns JSON.
func (h *OrgHandler) APICreateOrg(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	var req model.CreateOrgRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if len(req.Name) < 3 || len(req.Name) > 40 {
		respondError(w, http.StatusBadRequest, "Organization name must be between 3 and 40 characters")
		return
	}

	if req.Slug != "" {
		if err := validate.ValidateOrgSlug(req.Slug); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	inviteToken := strings.TrimSpace(req.Invite)
	if inviteToken == "" {
		inviteToken = strings.TrimSpace(r.URL.Query().Get("invite"))
	}
	hasInvite := h.hasValidCreationInvite(r, inviteToken)

	if reason, status := h.creationBlockedReason(ctx, user.ID, hasInvite); reason != "" {
		respondError(w, status, reason)
		return
	}

	org, err := h.orgService.CreateOrganization(ctx, user.ID, req.Name, req.Slug)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.created", "org:"+org.Slug, fmt.Sprintf("slug=%s;created_by=%d", org.Slug, user.ID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Organization created but its audit event could not be recorded")
			return
		}
	}

	// Consume the single-use creation invite only after the org exists, binding
	// it to the new owner (PART 35 invite mode).
	if hasInvite {
		_, _ = h.inviteService.ConsumeInvite(ctx, inviteToken, service.InviteKindOrgCreation, org.OwnerID)
	}

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"success": true,
		"organization": model.Organization{
			ID: org.ID, Name: org.Name, Slug: org.Slug, OwnerID: org.OwnerID,
			CreatedAt: org.CreatedAt, UpdatedAt: org.UpdatedAt,
		},
	})
}

// APIGetOrg returns a single organization as JSON.
func (h *OrgHandler) APIGetOrg(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	avatarSettings, avatarEmail, org, err := h.orgService.GetOrganizationAvatar(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	// PART 35 visibility: public orgs are viewable by anyone; a private org is
	// visible only to members, and a non-member gets 404 (not 403) so its
	// existence is not leaked.
	if canView, err := h.orgService.CanViewOrg(ctx, org, user.ID); err != nil || !canView {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"id": org.ID, "name": org.Name, "slug": org.Slug, "owner_id": org.OwnerID,
		"description": org.Description, "website": org.Website, "location": org.Location,
		"visibility": org.Visibility, "created_at": org.CreatedAt, "updated_at": org.UpdatedAt,
		"avatar": map[string]any{"type": avatarSettings.Type, "urls": avatarURLsForRequest(r, avatarSettings, avatarEmail, "org", org.ID)},
	})
}

// APIOrgSettings returns settings to organization owners and administrators.
func (h *OrgHandler) APIOrgSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Unable to load organization preferences")
		return
	}
	members, err := h.orgService.GetOrgMembers(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Unable to count organization members")
		return
	}
	_, requesterRole, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Unable to load organization permissions")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"general": map[string]any{
			"name": org.Name, "slug": org.Slug, "description": org.Description,
			"website": org.Website, "location": org.Location, "visibility": org.Visibility,
		},
		"members": map[string]any{
			"default_role": prefs.DefaultMemberRole, "require_2fa": prefs.Require2FA,
			"allow_invites": prefs.AllowInvites, "member_count": len(members),
		},
		"your_permissions": map[string]bool{
			"can_edit_settings": true, "can_manage_members": true,
			"can_manage_billing": false, "can_delete_org": requesterRole == "owner",
		},
	})
}

// APIOrgSessions returns active session metadata for organization members.
func (h *OrgHandler) APIOrgSessions(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	page, err := parseOrgSessionPage(r.URL.Query().Get("page"), 1)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid page")
		return
	}
	perPage, err := parseOrgSessionPage(r.URL.Query().Get("per_page"), 25)
	if err != nil || perPage > 100 {
		respondError(w, http.StatusBadRequest, "per_page must be between 1 and 100")
		return
	}
	sessions, total, err := h.orgService.ListOrgSessions(ctx, org.ID, page, perPage)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load organization sessions")
		return
	}
	pages := 0
	if total > 0 {
		pages = (total + perPage - 1) / perPage
	}
	response := struct {
		OK         bool                     `json:"ok"`
		Data       []service.OrgSessionInfo `json:"data"`
		Pagination struct {
			Page       int `json:"page"`
			PerPage    int `json:"per_page"`
			Total      int `json:"total"`
			TotalPages int `json:"total_pages"`
		} `json:"pagination"`
	}{OK: true, Data: sessions}
	response.Pagination.Page = page
	response.Pagination.PerPage = perPage
	response.Pagination.Total = total
	response.Pagination.TotalPages = pages
	if err := writeIndentedJSON(w, http.StatusOK, response); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
	}
}

func parseOrgSessionPage(value string, fallback int) (int, error) {
	if value == "" {
		return fallback, nil
	}
	page, err := strconv.Atoi(value)
	if err != nil || page < 1 {
		return 0, errors.New("page must be a positive integer")
	}
	return page, nil
}

// APIRevokeOrgSession ends an active session belonging to an organization member.
func (h *OrgHandler) APIRevokeOrgSession(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	err := h.orgService.RevokeOrgSession(ctx, org.ID, user.ID, chi.URLParam(r, "session_id"))
	switch {
	case errors.Is(err, service.ErrOrgSessionNotFound):
		respondError(w, http.StatusNotFound, "Organization session not found")
	case errors.Is(err, service.ErrInsufficientOrgRole), errors.Is(err, service.ErrOrgSessionOwnerProtected):
		respondError(w, http.StatusForbidden, "This organization session cannot be ended")
	case err != nil:
		respondError(w, http.StatusInternalServerError, "Failed to end organization session")
	default:
		setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
		w.WriteHeader(http.StatusNoContent)
	}
}

// OrgSessionsPage renders paginated active-session metadata for org managers.
func (h *OrgHandler) OrgSessionsPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.access_check_failed"), http.StatusInternalServerError)
		return
	}
	if role != "owner" && role != "admin" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	page, err := parseOrgSessionPage(r.URL.Query().Get("page"), 1)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	perPage, err := parseOrgSessionPage(r.URL.Query().Get("per_page"), 25)
	if err != nil || perPage > 100 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	sessions, total, err := h.orgService.ListOrgSessions(ctx, org.ID, page, perPage)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	totalPages := (total + perPage - 1) / perPage
	pageURL := func(target int) string {
		query := url.Values{"page": {strconv.Itoa(target)}, "per_page": {strconv.Itoa(perPage)}}
		return "?" + query.Encode()
	}
	data := struct {
		tmpl.Data
		Org         OrgView
		Sessions    []service.OrgSessionInfo
		Page        int
		PerPage     int
		Total       int
		TotalPages  int
		PreviousURL string
		NextURL     string
	}{
		Data:       h.pageData(r, org.Name+" — "+i18n.Tr(r, "pages.active_sessions"), user),
		Org:        OrgView{Name: org.Name, Slug: org.Slug},
		Sessions:   sessions,
		Page:       page,
		PerPage:    perPage,
		Total:      total,
		TotalPages: totalPages,
	}
	if page > 1 {
		data.PreviousURL = pageURL(page - 1)
	}
	if page < totalPages {
		data.NextURL = pageURL(page + 1)
	}
	h.renderer.Render(w, "template/org/security_sessions.tmpl", data)
}

// OrgRevokeSessionAction ends one member session through the CSRF-protected web form.
func (h *OrgHandler) OrgRevokeSessionAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.access_check_failed"), http.StatusInternalServerError)
		return
	}
	if role != "owner" && role != "admin" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	err = h.orgService.RevokeOrgSession(ctx, org.ID, user.ID, chi.URLParam(r, "session_id"))
	switch {
	case errors.Is(err, service.ErrOrgSessionNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, service.ErrInsufficientOrgRole), errors.Is(err, service.ErrOrgSessionOwnerProtected):
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	case err != nil:
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	http.Redirect(w, r, "/orgs/"+org.Slug+"/security/sessions", http.StatusSeeOther)
}

// APIAcceptOrgInvite accepts an invitation for the authenticated verified account.
func (h *OrgHandler) APIAcceptOrgInvite(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	inv, err := h.inviteService.AcceptOrgInvite(ctx, chi.URLParam(r, "token"), user.ID, user.Email)
	if err != nil {
		if errors.Is(err, service.ErrInviteAlreadyMember) {
			respondErrorCode(w, http.StatusConflict, "ALREADY_MEMBER", "Account is already an organization member")
			return
		}
		if errors.Is(err, service.ErrInviteEmailMismatch) {
			respondErrorCode(w, http.StatusForbidden, "INVITE_EMAIL_MISMATCH", "Invitation cannot be accepted")
			return
		}
		if errors.Is(err, service.ErrInviteInvalid) || errors.Is(err, service.ErrInviteKindMismatch) || errors.Is(err, service.ErrInviteExpired) || errors.Is(err, service.ErrInviteUsed) || errors.Is(err, service.ErrInviteRevoked) {
			respondError(w, http.StatusNotFound, "Invitation not found")
			return
		}
		respondError(w, http.StatusInternalServerError, "Failed to accept invitation")
		return
	}
	org, err := h.orgService.GetOrganizationByID(ctx, inv.OrgID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Invitation not found")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_joined", strconv.FormatInt(user.ID, 10), fmt.Sprintf("role=%s;join_method=invite", inv.Role)); err != nil {
			respondError(w, http.StatusInternalServerError, "Invitation accepted but the audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"org":       map[string]string{"slug": org.Slug, "name": org.Name},
		"role":      inv.Role,
		"joined_at": inv.JoinedAt.UTC().Format(time.RFC3339),
	})
}

// APIGetMembers returns the members of an organization as JSON.
func (h *OrgHandler) APIAddOrgMember(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var request struct {
		UserID int64  `json:"user_id"`
		Role   string `json:"role"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		respondError(w, http.StatusBadRequest, "Invalid member request")
		return
	}
	if request.UserID < 1 {
		respondError(w, http.StatusBadRequest, "user_id must be a positive integer")
		return
	}
	if request.Role == "" {
		request.Role = "member"
	}
	if request.Role != "member" && request.Role != "admin" {
		respondError(w, http.StatusBadRequest, "Role must be member or admin")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	_, actorRole, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to check organization membership")
		return
	}
	if request.Role == "admin" && actorRole != "owner" {
		respondError(w, http.StatusForbidden, "Only the organization owner may add an admin")
		return
	}
	member, err := h.orgService.AddActiveMember(ctx, org.ID, request.UserID, request.Role, h.emailVerificationIsRequired())
	if err != nil {
		switch {
		case errors.Is(err, service.ErrMemberAccountUnavailable):
			respondError(w, http.StatusNotFound, "Active user not found")
		case errors.Is(err, service.ErrAlreadyMember):
			respondError(w, http.StatusConflict, "User is already a member")
		default:
			respondError(w, http.StatusInternalServerError, "Failed to add organization member")
		}
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_joined", strconv.FormatInt(member.UserID, 10), "role="+member.Role+";join_method=direct"); err != nil {
			respondError(w, http.StatusInternalServerError, "Member added but audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"id": member.ID, "org_id": member.OrgID, "user_id": member.UserID,
		"role": member.Role, "created_at": member.JoinedAt,
	})
}

func (h *OrgHandler) APIGetMembers(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	// PART 35 visibility: a public org and its members are visible to anyone; a
	// private org's members are visible only to members, and a non-member gets
	// 404 (not 403) so the org's existence is not leaked.
	if canView, err := h.orgService.CanViewOrg(ctx, org, user.ID); err != nil || !canView {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	members, err := h.orgService.GetOrgMembers(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load members")
		return
	}

	items := make([]model.OrgMember, 0, len(members))
	for _, member := range members {
		items = append(items, model.OrgMember{
			ID: member.ID, OrgID: member.OrgID, UserID: member.UserID,
			Role: member.Role, JoinedAt: member.JoinedAt,
		})
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"members": items})
}

// APIGetOrgMember returns the public, organization-scoped fields for one
// membership. Private profile fields stay hidden until org visibility data is
// available from the user model.
func (h *OrgHandler) APIGetOrgMember(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	memberID, err := strconv.ParseInt(chi.URLParam(r, "member_id"), 10, 64)
	if err != nil || memberID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid member id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, false)
	if !ok {
		return
	}
	member, ok := h.apiOrgMember(w, ctx, org.ID, memberID)
	if !ok {
		return
	}
	profileUser, err := h.authService.GetUserByID(ctx, member.UserID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load member profile")
		return
	}
	response := map[string]any{
		"member_id":          member.ID,
		"username":           member.Username,
		"role":               member.Role,
		"joined_at":          member.JoinedAt,
		"profile_visibility": "hidden",
	}
	if profileUser.Visibility == "public" || profileUser.OrgVisibility {
		if profileUser.Visibility == "public" {
			response["profile_visibility"] = "public"
		} else {
			response["profile_visibility"] = "org_only"
		}
		if profileUser.DisplayName != nil && strings.TrimSpace(*profileUser.DisplayName) != "" {
			response["display_name"] = *profileUser.DisplayName
		}
		response["avatar"] = map[string]string{"64": avatarURLsForRequest(r, service.AvatarSettings{Type: profileUser.AvatarType, URL: profileUser.AvatarURL}, profileUser.Email, "user", profileUser.ID)["64"]}
		if profileUser.Visibility == "public" && profileUser.Bio != nil && strings.TrimSpace(*profileUser.Bio) != "" {
			response["bio"] = *profileUser.Bio
		}
	}
	respondJSON(w, http.StatusOK, response)
}

// APIUpdateOrgMember changes a member's role. Only owners and admins can
// manage membership; ownership changes must use the transfer endpoint.
func (h *OrgHandler) APIUpdateOrgMember(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	memberID, err := strconv.ParseInt(chi.URLParam(r, "member_id"), 10, 64)
	if err != nil || memberID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid member id")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid member update")
		return
	}
	if req.Role != "member" && req.Role != "admin" {
		respondError(w, http.StatusBadRequest, "Role must be member or admin")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	member, ok := h.apiOrgMember(w, ctx, org.ID, memberID)
	if !ok {
		return
	}
	if err := h.orgService.ChangeMemberRole(ctx, org.ID, member.UserID, req.Role); err != nil {
		if strings.Contains(err.Error(), "member not found") {
			respondError(w, http.StatusNotFound, "Member not found")
		} else if strings.Contains(err.Error(), "owner's role") {
			respondError(w, http.StatusConflict, "Organization owner role cannot be changed")
		} else {
			respondError(w, http.StatusInternalServerError, "Failed to update member role")
		}
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.role_changed", strconv.FormatInt(member.UserID, 10), fmt.Sprintf("old_role=%s;new_role=%s;changed_by=%d", member.Role, req.Role, user.ID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Member role updated but audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"member_id": memberID, "role": req.Role})
}

// APIRemoveOrgMember removes a non-owner organization member.
func (h *OrgHandler) APIRemoveOrgMember(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	memberID, err := strconv.ParseInt(chi.URLParam(r, "member_id"), 10, 64)
	if err != nil || memberID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid member id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	member, ok := h.apiOrgMember(w, ctx, org.ID, memberID)
	if !ok {
		return
	}
	if err := h.orgService.RemoveMember(ctx, org.ID, member.UserID); err != nil {
		if strings.Contains(err.Error(), "member not found") {
			respondError(w, http.StatusNotFound, "Member not found")
		} else if strings.Contains(err.Error(), "cannot remove the organization owner") {
			respondError(w, http.StatusConflict, "Organization owner cannot be removed")
		} else {
			respondError(w, http.StatusInternalServerError, "Failed to remove member")
		}
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.member_removed", strconv.FormatInt(member.UserID, 10), fmt.Sprintf("removed_by=%d", user.ID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Member removed but audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"member_id": memberID, "removed": true})
}

func (h *OrgHandler) apiMemberOrg(w http.ResponseWriter, r *http.Request, ctx context.Context, userID int64, requireManager bool) (*service.Organization, bool) {
	org, err := h.orgService.GetOrganizationBySlug(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return nil, false
	}
	if requireManager {
		_, role, err := h.orgService.IsMember(ctx, org.ID, userID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Failed to check organization membership")
			return nil, false
		}
		if role != "admin" && role != "owner" {
			respondError(w, http.StatusForbidden, "Only owners and admins may manage members")
			return nil, false
		}
		return org, true
	}
	if canView, err := h.orgService.CanViewOrg(ctx, org, userID); err != nil || !canView {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return nil, false
	}
	return org, true
}

func (h *OrgHandler) apiOrgMember(w http.ResponseWriter, ctx context.Context, orgID, memberID int64) (*service.OrgMemberDetail, bool) {
	members, err := h.orgService.GetMembersWithUsernames(ctx, orgID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load organization member")
		return nil, false
	}
	for _, member := range members {
		if member.ID == memberID {
			return member, true
		}
	}
	respondError(w, http.StatusNotFound, "Member not found")
	return nil, false
}

// APICreateOrgToken handles POST /api/v1/orgs/{slug}/tokens
// Only org owners and admins may create tokens.
func (h *OrgHandler) APICreateOrgToken(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	isMember, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, "Only org owners and admins can create tokens")
		return
	}

	var req struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		respondError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Permissions == nil {
		req.Permissions = []string{}
	}

	tok, plainToken, err := h.orgService.CreateOrgAPIToken(ctx, org.ID, user.ID, req.Name, req.Permissions, nil)
	if err != nil {
		if errors.Is(err, service.ErrTokenExpiryTooLong) {
			respondError(w, http.StatusBadRequest, "Token expiry exceeds the configured maximum")
			return
		}
		respondError(w, http.StatusInternalServerError, "Failed to create token")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_created", partialOrgAuditTokenID(tok.ID), strings.Join(req.Permissions, ",")); err != nil {
			respondError(w, http.StatusInternalServerError, "Token created but audit event could not be recorded")
			return
		}
	}

	// Pass the raw data directly — respondJSON already wraps it as
	// {"ok":true,"data":{...}}; pre-wrapping here would double-wrap it.
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"token":     plainToken,
		"org_token": tok,
	})
}

// APIListOrgTokens handles GET /api/v1/orgs/{slug}/tokens
// Returns all active tokens for the org. Only members can list tokens.
func (h *OrgHandler) APIListOrgTokens(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	isMember, _, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember {
		respondError(w, http.StatusForbidden, "Access denied")
		return
	}

	tokens, err := h.orgService.ListOrgTokens(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to list tokens")
		return
	}

	// Pass tokens directly — respondJSON already wraps it as
	// {"ok":true,"data":tokens}; pre-wrapping here would double-wrap it.
	respondJSON(w, http.StatusOK, tokens)
}

// APIGetOrgToken returns metadata for one token and never reveals its plaintext.
func (h *OrgHandler) APIGetOrgToken(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid token ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	tokens, err := h.orgService.ListOrgTokens(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load organization token")
		return
	}
	for _, token := range tokens {
		if token.ID == tokenID {
			respondJSON(w, http.StatusOK, token)
			return
		}
	}
	respondError(w, http.StatusNotFound, "Token not found")
}

// APIRevokeOrgToken handles DELETE /api/v1/orgs/{slug}/tokens/{tokenID}
// Only org owners and admins may revoke tokens.
func (h *OrgHandler) APIRevokeOrgToken(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	tokenIDStr := chi.URLParam(r, "tokenID")
	tokenID, err := strconv.ParseInt(tokenIDStr, 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid token ID")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	isMember, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, "Only org owners and admins can revoke tokens")
		return
	}

	if err := h.orgService.RevokeOrgToken(ctx, tokenID, org.ID); err != nil {
		respondError(w, http.StatusNotFound, "Token not found")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_revoked", partialOrgAuditTokenID(tokenID), ""); err != nil {
			respondError(w, http.StatusInternalServerError, "Token revoked but audit event could not be recorded")
			return
		}
	}

	respondJSON(w, http.StatusOK, nil)
}

// APIRotateOrgToken rotates one organization token owned by the organization.
func (h *OrgHandler) APIRotateOrgToken(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid token ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, ok := h.apiMemberOrg(w, r, ctx, user.ID, true)
	if !ok {
		return
	}
	plaintext, token, err := h.tokenService.RotateToken(ctx, tokenID, "org", org.ID)
	if errors.Is(err, service.ErrTokenNotFound) {
		respondError(w, http.StatusNotFound, "Token not found")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Unable to rotate organization token")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_rotated", partialOrgAuditTokenID(token.ID), ""); err != nil {
			respondError(w, http.StatusInternalServerError, "Token rotated but audit event could not be recorded")
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"id": token.ID, "token": plaintext})
}

// APITransferOrgOwnership handles POST /api/v1/orgs/{slug}/transfer
// Only the current owner may transfer ownership. The new owner must already be a member.
func (h *OrgHandler) APITransferOrgOwnership(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")

	var req struct {
		NewOwnerID int64 `json:"new_owner_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NewOwnerID == 0 {
		respondError(w, http.StatusBadRequest, "new_owner_id is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	if err := h.orgService.TransferOwnership(ctx, org.ID, user.ID, req.NewOwnerID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.ownership_transferred", strconv.FormatInt(req.NewOwnerID, 10), fmt.Sprintf("old_owner=%d;new_owner=%d", user.ID, req.NewOwnerID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Ownership changed but the audit event could not be recorded")
			return
		}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{"message": "Ownership transferred"})
}

// APIUpdateOrg handles PATCH /api/v1/orgs/{slug} — update General settings
// (name, description, website, location, visibility). Owners and admins only
// (PART 35 role permissions). Absent JSON fields fall back to the current
// stored value so a partial patch does not blank unspecified fields.
func (h *OrgHandler) APIUpdateOrg(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	isMember, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, "Only org owners and admins can update settings")
		return
	}

	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Website     *string `json:"website"`
		Location    *string `json:"location"`
		Visibility  *string `json:"visibility"`
		DefaultRole *string `json:"default_role"`
		Require2FA  *bool   `json:"require_2fa"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	in := service.OrgProfileUpdate{
		Name:        org.Name,
		Description: org.Description,
		Website:     org.Website,
		Location:    org.Location,
		Visibility:  org.Visibility,
	}
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.Description != nil {
		in.Description = *req.Description
	}
	if req.Website != nil {
		in.Website = *req.Website
	}
	if req.Location != nil {
		in.Location = *req.Location
	}
	if req.Visibility != nil {
		in.Visibility = *req.Visibility
	}
	changed := changedOrgProfileKeys(org, in)
	var preferenceUpdate *service.OrgPreferences
	if req.DefaultRole != nil || req.Require2FA != nil {
		prefs, err := h.orgService.GetOrCreateOrgPreferences(ctx, org.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Unable to load organization preferences")
			return
		}
		defaultRole := prefs.DefaultMemberRole
		require2FA := prefs.Require2FA
		if req.DefaultRole != nil {
			defaultRole = *req.DefaultRole
			if defaultRole != "member" && defaultRole != "admin" {
				respondError(w, http.StatusBadRequest, "default_role must be member or admin")
				return
			}
			if defaultRole != prefs.DefaultMemberRole {
				changed = append(changed, "default_member_role")
			}
		}
		if req.Require2FA != nil {
			require2FA = *req.Require2FA
			if require2FA != prefs.Require2FA {
				changed = append(changed, "require_2fa")
			}
		}
		preferenceUpdate = &service.OrgPreferences{DefaultMemberRole: defaultRole, Require2FA: require2FA}
	}

	if err := h.orgService.UpdateOrganization(ctx, org.ID, in); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if preferenceUpdate != nil {
		if err := h.orgService.UpdateOrgPreferences(ctx, org.ID, preferenceUpdate.DefaultMemberRole, preferenceUpdate.Require2FA); err != nil {
			respondError(w, http.StatusInternalServerError, "Organization profile updated but member preferences could not be saved")
			return
		}
	}

	updated, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to reload organization")
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.settings_updated", "org:"+org.Slug, "changed_keys="+strings.Join(changed, ",")+fmt.Sprintf(";changed_by=%d", user.ID)); err != nil {
			respondError(w, http.StatusInternalServerError, "Settings updated but the audit event could not be recorded")
			return
		}
	}

	respondJSON(w, http.StatusOK, updated)
}

// APIDeleteOrg handles DELETE /api/v1/orgs/{slug} — permanently delete an
// organization. Owner only (PART 35). FK cascade removes members, tokens,
// and org-owned custom domains.
func (h *OrgHandler) APIDeleteOrg(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	isMember, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || !isMember || role != "owner" {
		respondError(w, http.StatusForbidden, "Only the organization owner can delete it")
		return
	}

	members, err := h.orgService.GetMembersWithUsernames(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to load organization members")
		return
	}
	if err := h.orgService.DeleteOrganization(ctx, org.ID); err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.deleted", "org:"+org.Slug, fmt.Sprintf("slug=%s;deleted_by=%d;member_count=%d", org.Slug, user.ID, len(members))); err != nil {
			respondError(w, http.StatusInternalServerError, "Organization deleted but the audit event could not be recorded")
			return
		}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{"message": "Organization deleted"})
}
