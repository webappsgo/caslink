package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/validate"
)

func (h *AdminHandler) APIModerationOrgCreate(w http.ResponseWriter, r *http.Request) {
	if h.cfg.Server.Orgs.NormalizedCreationMode() == "disabled" {
		jsonAdminErr(w, http.StatusForbidden, "ORGANIZATIONS_DISABLED", "organization creation is disabled")
		return
	}
	var request struct {
		Slug  string `json:"slug"`
		Name  string `json:"name"`
		Owner string `json:"owner"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must contain slug, name, and owner")
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must contain one JSON object")
		return
	}
	request.Slug = strings.TrimSpace(request.Slug)
	request.Name = strings.TrimSpace(request.Name)
	request.Owner = strings.TrimSpace(request.Owner)
	if len(request.Name) < 3 || len(request.Name) > 40 || validate.ValidateOrgSlug(request.Slug) != nil || validate.ValidateUsername(request.Owner, false) != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ORGANIZATION", "slug, name, or owner is invalid")
		return
	}
	owner, err := h.authService.GetUserByUsername(r.Context(), request.Owner)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "OWNER_NOT_FOUND", "active regular user not found")
		return
	}
	var suspended bool
	var deletedAt *time.Time
	if err := h.store.UsersDB.QueryRowContext(r.Context(), `SELECT suspended, deleted_at FROM users WHERE id=?`, owner.ID).Scan(&suspended, &deletedAt); err != nil || suspended || deletedAt != nil {
		jsonAdminErr(w, http.StatusNotFound, "OWNER_NOT_FOUND", "active regular user not found")
		return
	}
	if maximum := h.cfg.Server.Orgs.MaxPerUser; maximum > 0 {
		count, err := h.orgService.CountOwnedOrgs(r.Context(), owner.ID)
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not validate owner limit")
			return
		}
		if count >= maximum {
			jsonAdminErr(w, http.StatusConflict, "OWNER_ORGANIZATION_LIMIT", "owner has reached the organization limit")
			return
		}
	}
	org, err := h.orgService.CreateOrganization(r.Context(), owner.ID, request.Name, request.Slug)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			jsonAdminErr(w, http.StatusConflict, "SLUG_TAKEN", "organization slug is already in use")
		} else {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ORGANIZATION", "organization could not be created")
		}
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "org.created", "organization:"+org.Slug, "created by administrator")
	created, err := h.orgService.GetModerationOrganization(r.Context(), org.Slug)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "organization was created but could not be loaded")
		return
	}
	_ = writeIndentedJSON(w, http.StatusCreated, created)
}

func (h *AdminHandler) APIModerationOrgInvites(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		h.apiCreateModerationOrgInvite(w, r)
		return
	}
	invites, err := h.inviteService.ListInviteHistoryByKind(r.Context(), service.InviteKindOrgCreation)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list organization creation codes")
		return
	}
	type item struct {
		ID        int64     `json:"id"`
		Label     string    `json:"label"`
		CreatedAt time.Time `json:"created_at"`
		ExpiresAt time.Time `json:"expires_at"`
		Status    string    `json:"status"`
	}
	items := make([]item, 0, len(invites))
	for _, invite := range invites {
		status := "active"
		switch {
		case invite.Revoked:
			status = "revoked"
		case invite.UseCount >= invite.MaxUses:
			status = "used"
		case !invite.ExpiresAt.After(time.Now()):
			status = "expired"
		}
		items = append(items, item{invite.ID, invite.Label, invite.CreatedAt, invite.ExpiresAt, status})
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *AdminHandler) apiCreateModerationOrgInvite(w http.ResponseWriter, r *http.Request) {
	if h.cfg.Server.Orgs.NormalizedCreationMode() != "invite" {
		jsonAdminErr(w, http.StatusConflict, "INVITE_MODE_REQUIRED", "organization creation codes require invite mode")
		return
	}
	var request struct {
		Label         string `json:"label"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body is invalid")
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must contain one JSON object")
		return
	}
	request.Label = strings.TrimSpace(request.Label)
	if len(request.Label) > 80 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_LABEL", "label must be at most 80 characters")
		return
	}
	if request.ExpiresInDays == 0 {
		request.ExpiresInDays = 7
	}
	if request.ExpiresInDays < 1 || request.ExpiresInDays > 30 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_EXPIRY", "expires_in_days must be between 1 and 30")
		return
	}
	actor := apiActorID(r)
	createdBy := int64(0)
	if actor != nil {
		createdBy = *actor
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{Kind: service.InviteKindOrgCreation, Label: request.Label, CreatedBy: createdBy, TTL: time.Duration(request.ExpiresInDays) * 24 * time.Hour})
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not issue organization creation code")
		return
	}
	h.recordAudit(r, actor, "org.creation_code_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "organization creation code issued")
	_ = writeIndentedJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": invite.ID, "code": code, "label": invite.Label, "expires_at": invite.ExpiresAt}})
}

func (h *AdminHandler) APIModerationOrgInviteRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "invite_id"), 10, 64)
	if err != nil || id < 1 {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "organization creation code not found")
		return
	}
	if err := h.inviteService.RevokeInviteByKind(r.Context(), id, service.InviteKindOrgCreation); err != nil {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "organization creation code not found")
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "org.creation_code_revoked", "invite:"+strconv.FormatInt(id, 10), "organization creation code revoked")
	jsonAdminOK(w, map[string]int64{"id": id})
}

func (h *AdminHandler) APIModerationOrgs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_LIMIT", "limit must be between 1 and 100")
			return
		}
		limit = value
	}
	cursorID := int64(0)
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || len(decoded) == 0 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_CURSOR", "cursor is invalid")
			return
		}
		cursorID, err = strconv.ParseInt(string(decoded), 10, 64)
		if err != nil || cursorID < 1 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_CURSOR", "cursor is invalid")
			return
		}
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "active" && status != "disabled" && status != "deleted" {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_STATUS", "status must be active, disabled, or deleted")
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 100 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_QUERY", "q must be at most 100 characters")
		return
	}
	items, more, err := h.orgService.ListModerationPage(r.Context(), cursorID, limit, status, query)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list organizations")
		return
	}
	var next any
	if more && len(items) > 0 {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(items[len(items)-1].ID, 10)))
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

func (h *AdminHandler) APIModerationOrgDetail(w http.ResponseWriter, r *http.Request) {
	item, err := h.orgService.GetModerationOrganization(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "organization not found")
		return
	}
	_ = writeIndentedJSON(w, http.StatusOK, item)
}

func (h *AdminHandler) APIModerationOrgDisable(w http.ResponseWriter, r *http.Request) {
	h.apiSetModerationOrgStatus(w, r, "disabled")
}

func (h *AdminHandler) APIModerationOrgEnable(w http.ResponseWriter, r *http.Request) {
	h.apiSetModerationOrgStatus(w, r, "active")
}

func (h *AdminHandler) apiSetModerationOrgStatus(w http.ResponseWriter, r *http.Request, status string) {
	if r.Body != nil && r.Body != http.NoBody {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1))
		if err != nil || len(body) != 0 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must be empty")
			return
		}
	}
	slug := chi.URLParam(r, "slug")
	actorID := apiActorID(r)
	adminID := int64(0)
	if actorID != nil {
		adminID = *actorID
	}
	if err := h.orgService.SetModerationStatus(r.Context(), slug, status, adminID); err != nil {
		if errors.Is(err, service.ErrModerationOrgNotFound) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "organization not found")
		} else if errors.Is(err, service.ErrModerationOrgDeleted) {
			jsonAdminErr(w, http.StatusConflict, "ORGANIZATION_DELETED", "organization is already deleted")
		} else {
			jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update organization status")
		}
		return
	}
	action := "org.disabled"
	if status == "active" {
		action = "org.enabled"
	}
	h.recordAudit(r, actorID, action, "organization:"+slug, "status="+status)
	_ = writeIndentedJSON(w, http.StatusOK, map[string]string{"slug": slug, "status": status})
}

func (h *AdminHandler) APIModerationOrgDelete(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Confirm bool   `json:"confirm"`
		Slug    string `json:"slug"`
		Reason  string `json:"reason"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must contain confirm and reason")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "request body must contain one JSON object")
		return
	}
	slug := chi.URLParam(r, "slug")
	if !request.Confirm || request.Slug != slug || len(strings.TrimSpace(request.Reason)) < 10 || len(strings.TrimSpace(request.Reason)) > 500 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "confirm, slug, or reason is invalid")
		return
	}
	purgeAfter, err := h.orgService.SoftDeleteForModeration(r.Context(), slug)
	if err != nil {
		if errors.Is(err, service.ErrModerationOrgNotFound) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "organization not found")
		} else if errors.Is(err, service.ErrModerationOrgDeleted) {
			jsonAdminErr(w, http.StatusConflict, "ORGANIZATION_DELETED", "organization is already deleted")
		} else {
			jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to delete organization")
		}
		return
	}
	actorID := apiActorID(r)
	h.recordAudit(r, actorID, "org.deleted", "organization:"+slug, "reason="+strings.TrimSpace(request.Reason))
	_ = writeIndentedJSON(w, http.StatusAccepted, map[string]string{"slug": slug, "status": "deleted", "purge_after": purgeAfter.UTC().Format("2006-01-02T15:04:05Z")})
}
