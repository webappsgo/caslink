package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// DomainHandler handles custom domain operations
type DomainHandler struct {
	domainService *service.DomainService
	authService   *service.AuthService
	orgService    *service.OrgService
	auditService  *service.AuditService
	renderer      *tmpl.Renderer
	cfg           *config.ServerConfig
}

func (h *DomainHandler) SetPageRenderer(renderer *tmpl.Renderer, cfg *config.ServerConfig) {
	h.renderer, h.cfg = renderer, cfg
}

// NewDomainHandler creates a new domain handler
func NewDomainHandler(domainService *service.DomainService, authService *service.AuthService, orgService *service.OrgService, auditService *service.AuditService) *DomainHandler {
	return &DomainHandler{
		domainService: domainService,
		authService:   authService,
		orgService:    orgService,
		auditService:  auditService,
	}
}

// ListUserDomains lists all custom domains for the current user.
func (h *DomainHandler) ListUserDomains(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	domains, err := h.domainService.GetUserDomains(ctx, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"domains": domains,
	})
}

// AddUserDomain handles adding a custom domain for a user
func (h *DomainHandler) AddUserDomain(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get user from session
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	// Parse request
	var req model.AddDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	// Add domain
	domain, err := h.domainService.AddDomain(ctx, "user", user.ID, req.Domain)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Return created domain with the DNS records the owner must configure.
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"domain":           domain,
		"dns_instructions": h.domainService.BuildDNSInstructions(ctx, domain),
	})
}

// VerifyUserDomain triggers domain verification for a user-owned domain.
// Checks for the required DNS TXT record and marks the domain verified on success.
func (h *DomainHandler) VerifyUserDomain(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	domainName := chi.URLParam(r, "domain")

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	// Resolve domain ID and confirm the caller owns it.
	domains, err := h.domainService.GetUserDomains(ctx, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	var domainID int64
	for _, d := range domains {
		if d.Domain == domainName {
			domainID = d.ID
			break
		}
	}
	if domainID == 0 {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	if err := h.domainService.VerifyDomain(ctx, domainID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("verification triggered for %s", domainName),
	})
}

// ListOrgDomains lists all custom domains for an organization.
func (h *DomainHandler) ListOrgDomains(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := chi.URLParam(r, "slug")

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || role != "owner" && role != "admin" {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}

	domains, err := h.domainService.GetOrgDomains(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"domains": domains,
	})
}

// AddOrgDomain adds a custom domain for an organization.
func (h *DomainHandler) AddOrgDomain(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := chi.URLParam(r, "slug")

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}

	var req model.AddDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	domain, err := h.domainService.AddDomain(ctx, "org", org.ID, req.Domain)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"domain":           domain,
		"dns_instructions": h.domainService.BuildDNSInstructions(ctx, domain),
	})
}

// VerifyOrgDomain triggers DNS-TXT ownership verification for an
// organization-owned custom domain. Requires owner or admin role.
func (h *DomainHandler) VerifyOrgDomain(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := chi.URLParam(r, "slug")
	domainName := chi.URLParam(r, "domain")

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}

	// Resolve domain ID and confirm it belongs to this organization.
	domains, err := h.domainService.GetOrgDomains(ctx, org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	var domainID int64
	for _, d := range domains {
		if d.Domain == domainName {
			domainID = d.ID
			break
		}
	}
	if domainID == 0 {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	if err := h.domainService.VerifyDomain(ctx, domainID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("verification triggered for %s", domainName),
	})
}

// ---- API mirror handlers (/api/v1) -------------------------------------
//
// PART 14 requires every user-facing web route to have a matching versioned
// API route. These methods mirror the web handlers above but resolve the
// acting user from a Bearer user-token as well as a session cookie, and emit
// the canonical {"ok":true,"data":...} envelope via respondJSON.

// currentAPIUser resolves the acting user from an active session or, failing
// that, from a user-scoped Bearer token. Admin- and org-scoped tokens are
// rejected here so user-owned domain routes stay scoped to the token owner.
func (h *DomainHandler) currentAPIUser(r *http.Request) (*service.User, bool) {
	if user, ok := getUserFromRequest(r); ok {
		return user, true
	}
	rec, ok := getBearerFromRequest(r)
	if !ok || !strings.EqualFold(rec.OwnerType, "user") {
		return nil, false
	}
	user, err := h.authService.GetUserByID(r.Context(), rec.OwnerID)
	if err != nil {
		return nil, false
	}
	return user, true
}

// domainIDByName returns the ID of the named domain within the supplied
// owner-scoped list, or 0 when the caller does not own it.
func domainIDByName(domains []*service.CustomDomain, name string) int64 {
	for _, d := range domains {
		if d.Domain == name {
			return d.ID
		}
	}
	return 0
}

// apiOrgForMember resolves the org by slug and confirms the acting user is a
// member; when requireManage is set, owner or admin role is required. On
// failure it writes the error response and returns false.
func (h *DomainHandler) apiOrgForMember(w http.ResponseWriter, ctx context.Context, user *service.User, slug string, requireManage bool) (*service.Organization, bool) {
	org, err := h.orgService.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.T(i18n.LangFromContext(ctx), "errors.not_found"))
		return nil, false
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || role == "" {
		respondError(w, http.StatusForbidden, i18n.T(i18n.LangFromContext(ctx), "errors.forbidden"))
		return nil, false
	}
	if requireManage && role != "owner" && role != "admin" {
		respondError(w, http.StatusForbidden, i18n.T(i18n.LangFromContext(ctx), "errors.forbidden"))
		return nil, false
	}
	return org, true
}

// APIListUserDomains — GET /api/v1/users/domains
func (h *DomainHandler) APIListUserDomains(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if domains == nil {
		domains = []*service.CustomDomain{}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"domains": domains})
}

// APIAddUserDomain — POST /api/v1/users/domains
func (h *DomainHandler) APIAddUserDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var req model.AddDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	domain, err := h.domainService.AddDomain(r.Context(), "user", user.ID, req.Domain)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"domain":           domain,
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), domain),
	})
}

// APIVerifyUserDomain — POST /api/v1/users/domains/{domain}/verify
func (h *DomainHandler) APIVerifyUserDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domainName := chi.URLParam(r, "domain")
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	domainID := domainIDByName(domains, domainName)
	if domainID == 0 {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := h.domainService.VerifyDomain(r.Context(), domainID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("verification triggered for %s", domainName),
	})
}

// APIListOrgDomains — GET /api/v1/orgs/{slug}/domains
func (h *DomainHandler) APIListOrgDomains(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if domains == nil {
		domains = []*service.CustomDomain{}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"domains": domains})
}

// APIAddOrgDomain — POST /api/v1/orgs/{slug}/domains
func (h *DomainHandler) APIAddOrgDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	var req model.AddDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	domain, err := h.domainService.AddDomain(r.Context(), "org", org.ID, req.Domain)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"domain":           domain,
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), domain),
	})
}

func decodeDomainTargetRequest(w http.ResponseWriter, r *http.Request) (*service.DomainTarget, error) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	var request struct {
		Target json.RawMessage `json:"target"`
	}
	if err := decoder.Decode(&request); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("request must contain one JSON object")
	}
	if len(request.Target) == 0 {
		return nil, errors.New("target is required")
	}
	if string(bytes.TrimSpace(request.Target)) == "null" {
		return nil, nil
	}
	var target service.DomainTarget
	targetDecoder := json.NewDecoder(bytes.NewReader(request.Target))
	targetDecoder.DisallowUnknownFields()
	if err := targetDecoder.Decode(&target); err != nil {
		return nil, err
	}
	if err := targetDecoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("target must contain one JSON object")
	}
	return &target, nil
}

func (h *DomainHandler) APISetUserDomainTarget(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	target, err := decodeDomainTargetRequest(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	domain, err := h.domainService.SetDomainTarget(r.Context(), "user", user.ID, chi.URLParam(r, "domain"), target)
	if err != nil {
		respondError(w, domainStatusFromError(err), i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"domain": domain})
}

func (h *DomainHandler) APISetOrgDomainTarget(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	target, err := decodeDomainTargetRequest(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	domain, err := h.domainService.SetDomainTarget(r.Context(), "org", org.ID, chi.URLParam(r, "domain"), target)
	if err != nil {
		respondError(w, domainStatusFromError(err), i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"domain": domain})
}

func decodeDomainUseRequest(w http.ResponseWriter, r *http.Request, field string) (bool, error) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return false, errors.New("request must contain one boolean field")
	}
	nameToken, err := decoder.Token()
	name, ok := nameToken.(string)
	if err != nil || !ok || name != field {
		return false, errors.New("request field is missing")
	}
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return false, err
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return false, errors.New("request must contain exactly one field")
	}
	var enabled bool
	if err := json.Unmarshal(raw, &enabled); err != nil {
		return false, errors.New("request field must be a boolean")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return false, errors.New("request must contain one JSON object")
	}
	return enabled, nil
}

func (h *DomainHandler) setUserDomainUse(w http.ResponseWriter, r *http.Request, field string) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	enabled, err := decodeDomainUseRequest(w, r, field)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var domain *service.CustomDomain
	if field == "cover_subdomains" {
		domain, err = h.domainService.SetDomainCoverSubdomains(r.Context(), "user", user.ID, chi.URLParam(r, "domain"), enabled)
	} else {
		domain, err = h.domainService.SetDomainWebEnabled(r.Context(), "user", user.ID, chi.URLParam(r, "domain"), enabled)
	}
	if err != nil {
		respondError(w, domainStatusFromError(err), i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"domain": domain})
}

func (h *DomainHandler) setOrgDomainUse(w http.ResponseWriter, r *http.Request, field string) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	enabled, err := decodeDomainUseRequest(w, r, field)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var domain *service.CustomDomain
	if field == "cover_subdomains" {
		domain, err = h.domainService.SetDomainCoverSubdomains(r.Context(), "org", org.ID, chi.URLParam(r, "domain"), enabled)
	} else {
		domain, err = h.domainService.SetDomainWebEnabled(r.Context(), "org", org.ID, chi.URLParam(r, "domain"), enabled)
	}
	if err != nil {
		respondError(w, domainStatusFromError(err), i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"domain": domain})
}

func (h *DomainHandler) APISetUserDomainSubdomains(w http.ResponseWriter, r *http.Request) {
	h.setUserDomainUse(w, r, "cover_subdomains")
}

func (h *DomainHandler) APISetUserDomainWeb(w http.ResponseWriter, r *http.Request) {
	h.setUserDomainUse(w, r, "web_enabled")
}

func (h *DomainHandler) APISetOrgDomainSubdomains(w http.ResponseWriter, r *http.Request) {
	h.setOrgDomainUse(w, r, "cover_subdomains")
}

func (h *DomainHandler) APISetOrgDomainWeb(w http.ResponseWriter, r *http.Request) {
	h.setOrgDomainUse(w, r, "web_enabled")
}

// APIVerifyOrgDomain — POST /api/v1/orgs/{slug}/domains/{domain}/verify
func (h *DomainHandler) APIVerifyOrgDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domainName := chi.URLParam(r, "domain")
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	domainID := domainIDByName(domains, domainName)
	if domainID == 0 {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := h.domainService.VerifyDomain(r.Context(), domainID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("verification triggered for %s", domainName),
	})
}

// domainByName returns the named domain from an owner-scoped list, or nil when
// the caller does not own it.
func domainByName(domains []*service.CustomDomain, name string) *service.CustomDomain {
	for _, d := range domains {
		if d.Domain == name {
			return d
		}
	}
	return nil
}

// APIGetUserDomain — GET /api/v1/users/domains/{domain}
func (h *DomainHandler) APIGetUserDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"domain":           cd,
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), cd),
	})
}

// APIUserDomainDNS — GET /api/v1/users/domains/{domain}/dns
func (h *DomainHandler) APIUserDomainDNS(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), cd),
	})
}

// APIDeleteUserDomain — DELETE /api/v1/users/domains/{domain}
func (h *DomainHandler) APIDeleteUserDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domainName := chi.URLParam(r, "domain")
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, domainName)
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := h.domainService.DeleteOwnedDomain(r.Context(), "user", user.ID, cd.ID); err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("domain %s deleted", domainName),
	})
}

// APIGetOrgDomain — GET /api/v1/orgs/{slug}/domains/{domain}
func (h *DomainHandler) APIGetOrgDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"domain":           cd,
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), cd),
	})
}

// APIOrgDomainDNS — GET /api/v1/orgs/{slug}/domains/{domain}/dns
func (h *DomainHandler) APIOrgDomainDNS(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"dns_instructions": h.domainService.BuildDNSInstructions(r.Context(), cd),
	})
}

// APIDeleteOrgDomain — DELETE /api/v1/orgs/{slug}/domains/{domain}
// Requires owner or admin role in the organization.
func (h *DomainHandler) APIDeleteOrgDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domainName := chi.URLParam(r, "domain")
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, domainName)
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := h.domainService.DeleteOwnedDomain(r.Context(), "org", org.ID, cd.ID); err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("domain %s deleted", domainName),
	})
}

// APIUserDomainSSL — GET /api/v1/users/domains/{domain}/ssl
// Reports the SSL state for a user-owned domain. Read-only; issuance and
// renewal are automatic for non-wildcard domains via the server's autocert
// manager, so this endpoint exposes status only, never triggers issuance.
func (h *DomainHandler) APIUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	domains, err := h.domainService.GetUserDomains(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ssl": h.domainService.SSLStatusFor(r.Context(), cd),
	})
}

// APIOrgDomainSSL — GET /api/v1/orgs/{slug}/domains/{domain}/ssl
// Reports SSL state to organization owners and admins.
func (h *DomainHandler) APIOrgDomainSSL(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	domains, err := h.domainService.GetOrgDomains(r.Context(), org.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	cd := domainByName(domains, chi.URLParam(r, "domain"))
	if cd == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ssl": h.domainService.SSLStatusFor(r.Context(), cd),
	})
}

// sslStatusFromError maps a domain SSL service error to an HTTP status.
// Ownership failures are 404, a real issuance failure (ACME/DNS round-trip
// failed) is 500, and every configuration/validation failure — invalid
// provider, bad credentials, challenge failure, unverified domain, SSL not
// configured — is a 400 the caller can correct.
func sslStatusFromError(err error) int {
	switch {
	case errors.Is(err, model.ErrDomainNotFound):
		return http.StatusNotFound
	case errors.Is(err, model.ErrSSLIssuanceFailed):
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

// ownerSSLStatus loads an owner-scoped domain and returns its SSL status report,
// used by the automatic-challenge path where no synchronous issuance happens
// (the autocert manager mints the cert on the first TLS handshake).
func (h *DomainHandler) ownerSSLStatus(r *http.Request, ownerType string, ownerID int64, domainName string) (service.SSLStatusInfo, bool) {
	var domains []*service.CustomDomain
	var err error
	if ownerType == "org" {
		domains, err = h.domainService.GetOrgDomains(r.Context(), ownerID)
	} else {
		domains, err = h.domainService.GetUserDomains(r.Context(), ownerID)
	}
	if err != nil {
		return service.SSLStatusInfo{}, false
	}
	cd := domainByName(domains, domainName)
	if cd == nil {
		return service.SSLStatusInfo{}, false
	}
	return h.domainService.SSLStatusFor(r.Context(), cd), true
}

// configureDomainSSL handles POST .../domains/{domain}/ssl for both owner types.
// For dns-01 it validates + stores the encrypted provider credentials and
// synchronously issues the certificate; for auto/http-01/tls-alpn-01 issuance is
// automatic (autocert manager) so it only reports current status.
func (h *DomainHandler) configureDomainSSL(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, domainName string) {
	var req model.SSLProviderRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	challenge := strings.ToLower(strings.TrimSpace(req.Challenge))
	if challenge == "" {
		if strings.TrimSpace(req.Provider) != "" {
			challenge = "dns-01"
		} else {
			challenge = "auto"
		}
	}

	if challenge != "dns-01" {
		status, ok := h.ownerSSLStatus(r, ownerType, ownerID, domainName)
		if !ok {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"ssl":     status,
			"message": "SSL issuance for this challenge type is automatic; the certificate is obtained on first request.",
		})
		return
	}

	if err := h.domainService.SetDNSProvider(r.Context(), ownerType, ownerID, domainName, req.Provider, req.Credentials); err != nil {
		respondError(w, sslStatusFromError(err), err.Error())
		return
	}
	cd, err := h.domainService.IssueDNS01Cert(r.Context(), ownerType, ownerID, domainName)
	if err != nil {
		respondError(w, sslStatusFromError(err), err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ssl": h.domainService.SSLStatusFor(r.Context(), cd),
	})
}

// renewDomainSSL handles POST .../domains/{domain}/ssl/renew for both owner
// types by forcing a DNS-01 re-issue. Domains on automatic challenges renew
// themselves; calling renew on one (no DNS provider configured) returns a 400.
func (h *DomainHandler) renewDomainSSL(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, domainName string) {
	cd, err := h.domainService.IssueDNS01Cert(r.Context(), ownerType, ownerID, domainName)
	if err != nil {
		respondError(w, sslStatusFromError(err), err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ssl": h.domainService.SSLStatusFor(r.Context(), cd),
	})
}

// APIUserDomainSSLConfigure — POST /api/v1/users/domains/{domain}/ssl
func (h *DomainHandler) APIUserDomainSSLConfigure(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	h.configureDomainSSL(w, r, "user", user.ID, chi.URLParam(r, "domain"))
}

// APIUserDomainSSLRenew — POST /api/v1/users/domains/{domain}/ssl/renew
func (h *DomainHandler) APIUserDomainSSLRenew(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	h.renewDomainSSL(w, r, "user", user.ID, chi.URLParam(r, "domain"))
}

// APIOrgDomainSSLConfigure — POST /api/v1/orgs/{slug}/domains/{domain}/ssl
// Requires owner or admin role in the organization (manage permission).
func (h *DomainHandler) APIOrgDomainSSLConfigure(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	h.configureDomainSSL(w, r, "org", org.ID, chi.URLParam(r, "domain"))
}

// APIOrgDomainSSLRenew — POST /api/v1/orgs/{slug}/domains/{domain}/ssl/renew
// Requires owner or admin role in the organization (manage permission).
func (h *DomainHandler) APIOrgDomainSSLRenew(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	org, ok := h.apiOrgForMember(w, r.Context(), user, chi.URLParam(r, "slug"), true)
	if !ok {
		return
	}
	h.renewDomainSSL(w, r, "org", org.ID, chi.URLParam(r, "domain"))
}

// adminActorID returns a pointer to the acting admin's numeric ID, resolved
// from the admin-scoped (adm_) bearer token the RequireBearerAdmin gate has
// already validated. Nil when no bearer record is present (defensive only).
func adminActorID(r *http.Request) *int64 {
	rec, ok := getBearerFromRequest(r)
	if !ok {
		return nil
	}
	id := rec.OwnerID
	return &id
}

// recordAdminAudit writes a best-effort admin audit-log entry for a domain
// action. The domain custom_domain_audit trail is written by the service
// layer; this adds the server-wide admin audit record (append-only audit.log).
func (h *DomainHandler) recordAdminAudit(r *http.Request, action, resource, details string) {
	if h.auditService == nil {
		return
	}
	_ = h.auditService.RecordEvent(r.Context(), adminActorID(r), "admin", action, resource, details, realClientIP(r), r.UserAgent())
}

// domainStatusFromError maps a domain-service error to the correct HTTP status.
func domainStatusFromError(err error) int {
	if errors.Is(err, model.ErrDomainNotFound) {
		return http.StatusNotFound
	}
	return http.StatusBadRequest
}

// APIAdminListDomains — GET /api/v1/server/{admin_path}/domains
// Lists every custom domain across all owners, paginated (default 250).
func (h *DomainHandler) APIAdminListDomains(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	limit := 250
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	domains, total, err := h.domainService.ListAllDomains(r.Context(), page, limit)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if domains == nil {
		domains = []*service.CustomDomain{}
	}
	_ = writeIndentedJSON(w, http.StatusOK, APIResponse{
		OK:         true,
		Data:       domains,
		Pagination: NewPagination(page, limit, total),
	})
}

// APIAdminGetDomain — GET .../domains/{domain}
func (h *DomainHandler) APIAdminGetDomain(w http.ResponseWriter, r *http.Request) {
	domainName := chi.URLParam(r, "domain")
	domain, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"domain": domain})
}

// APIAdminDeleteDomain — DELETE .../domains/{domain}
// Force-deletes any domain regardless of owner (cascades its audit rows).
func (h *DomainHandler) APIAdminDeleteDomain(w http.ResponseWriter, r *http.Request) {
	domainName := chi.URLParam(r, "domain")
	domain, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	if err := h.domainService.AdminDeleteDomain(r.Context(), domain.ID, adminActorID(r)); err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	h.recordAdminAudit(r, "domain.force_delete", "domain:"+domain.Domain, fmt.Sprintf("force-deleted %s (owner %s:%d)", domain.Domain, domain.OwnerType, domain.OwnerID))
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("domain %s deleted", domain.Domain),
	})
}

// APIAdminSuspendDomain — POST .../domains/{domain}/suspend
func (h *DomainHandler) APIAdminSuspendDomain(w http.ResponseWriter, r *http.Request) {
	domainName := chi.URLParam(r, "domain")
	domain, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	if err := h.domainService.SuspendDomain(r.Context(), domain.ID, adminActorID(r)); err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	h.recordAdminAudit(r, "domain.suspend", "domain:"+domain.Domain, fmt.Sprintf("suspended %s", domain.Domain))
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("domain %s suspended", domain.Domain),
	})
}

// APIAdminUnsuspendDomain — POST .../domains/{domain}/unsuspend
func (h *DomainHandler) APIAdminUnsuspendDomain(w http.ResponseWriter, r *http.Request) {
	domainName := chi.URLParam(r, "domain")
	domain, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	if err := h.domainService.UnsuspendDomain(r.Context(), domain.ID, adminActorID(r)); err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	h.recordAdminAudit(r, "domain.unsuspend", "domain:"+domain.Domain, fmt.Sprintf("unsuspended %s", domain.Domain))
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": fmt.Sprintf("domain %s unsuspended", domain.Domain),
	})
}

// APIAdminSSLRenew forces DNS-01 certificate issuance for a domain across owners.
func (h *DomainHandler) APIAdminSSLRenew(w http.ResponseWriter, r *http.Request) {
	domainName := chi.URLParam(r, "domain")
	domain, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		respondError(w, domainStatusFromError(err), err.Error())
		return
	}
	renewed, err := h.domainService.IssueDNS01Cert(r.Context(), domain.OwnerType, domain.OwnerID, domain.Domain)
	if err != nil {
		respondError(w, sslStatusFromError(err), err.Error())
		return
	}
	h.recordAdminAudit(r, "domain.ssl_renew", "domain:"+domain.Domain, "forced SSL renewal for "+domain.Domain)
	respondJSON(w, http.StatusOK, map[string]interface{}{"ssl": h.domainService.SSLStatusFor(r.Context(), renewed)})
}
