package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type apiAdminInvite struct {
	ID        int64      `json:"id"`
	Status    string     `json:"status"`
	UseCount  int        `json:"use_count"`
	MaxUses   int        `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// AdminInviteSummary is one caller-owned invite listed by the Server Admin API.
type AdminInviteSummary = apiAdminInvite

// AdminInviteCreatedResponse contains the one-time URL returned when an admin invite is issued.
type AdminInviteCreatedResponse struct {
	ID        string     `json:"id"`
	URL       string     `json:"url"`
	ExpiresAt *time.Time `json:"expires_at"`
	MaxUses   int        `json:"max_uses"`
}

// AdminInviteValidationResponse reports a valid Server Admin invite without consuming it.
type AdminInviteValidationResponse struct {
	Valid     bool       `json:"valid"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// AdminInviteAcceptanceResponse reports the account created from a Server Admin invite.
type AdminInviteAcceptanceResponse struct {
	Admin struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	} `json:"admin"`
	Status string `json:"status"`
}

// InviteRevokedResponse reports that an invitation was revoked.
type InviteRevokedResponse struct {
	Status string `json:"status"`
}

func adminInviteStatus(invite *service.Invite, now time.Time) string {
	switch {
	case invite.Revoked:
		return "revoked"
	case invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses:
		return "used"
	case invite.HasExpiry && !invite.ExpiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

func adminInviteAPIValue(invite *service.Invite, now time.Time) apiAdminInvite {
	var expiresAt *time.Time
	if invite.HasExpiry {
		value := invite.ExpiresAt.UTC()
		expiresAt = &value
	}
	return apiAdminInvite{ID: invite.ID, Status: adminInviteStatus(invite, now), UseCount: invite.UseCount, MaxUses: invite.MaxUses, ExpiresAt: expiresAt, CreatedAt: invite.CreatedAt.UTC()}
}

// APICreateAdminInvite issues a shareable Server Admin invite URL once.
func (h *AdminHandler) APICreateAdminInvite(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ExpiresAt *time.Time `json:"expires_at"`
		MaxUses   *int       `json:"max_uses"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	ttl := time.Duration(0)
	if request.ExpiresAt != nil {
		_, offset := request.ExpiresAt.Zone()
		if offset != 0 || !request.ExpiresAt.After(time.Now()) {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		ttl = time.Until(*request.ExpiresAt)
	}

	maxUses := 1
	if request.MaxUses != nil {
		maxUses = *request.MaxUses
		if maxUses < 0 || maxUses > 100 {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	serviceMaxUses := maxUses
	if maxUses == 0 {
		serviceMaxUses = -1
	}

	actor := apiActorID(r)
	if actor == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind: service.InviteKindAdminRegistration, CreatedBy: *actor,
		TTL: ttl, MaxUses: serviceMaxUses,
	})
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, actor, "audit.admin_invite_token_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "max_uses="+strconv.Itoa(maxUses))
	inviteURL := requestBaseURL(r, h.cfg) + "/server/auth/invite/server/" + code
	w.Header().Set("Cache-Control", "no-store")
	respondJSON(w, http.StatusCreated, AdminInviteCreatedResponse{
		ID: strconv.FormatInt(invite.ID, 10), URL: inviteURL,
		ExpiresAt: adminInviteAPIValue(invite, time.Now().UTC()).ExpiresAt, MaxUses: invite.MaxUses,
	})
}

// APIAdminInvites lists only the authenticated administrator's own invites.
func (h *AdminHandler) APIAdminInvites(w http.ResponseWriter, r *http.Request) {
	actor := apiActorID(r)
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	if actor == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	invites, err := h.inviteService.ListInviteHistoryByCreator(r.Context(), service.InviteKindAdminRegistration, *actor)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	now := time.Now().UTC()
	w.Header().Set("Cache-Control", "no-store")
	items := make([]apiAdminInvite, 0, len(invites))
	for _, invite := range invites {
		items = append(items, adminInviteAPIValue(invite, now))
	}
	respondJSON(w, http.StatusOK, items)
}

// APIRevokeAdminInvite revokes an invite only when the caller created it.
func (h *AdminHandler) APIRevokeAdminInvite(w http.ResponseWriter, r *http.Request) {
	actor := apiActorID(r)
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	if actor == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.inviteService.RevokeInviteByCreator(r.Context(), id, service.InviteKindAdminRegistration, *actor); err != nil {
		if errors.Is(err, service.ErrInviteInvalid) {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, actor, "admin_invite_revoked", "invite:"+strconv.FormatInt(id, 10), "")
	respondJSON(w, http.StatusOK, InviteRevokedResponse{Status: "revoked"})
}
