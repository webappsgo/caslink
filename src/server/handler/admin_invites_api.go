package handler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/validate"
)

type apiUserInvite struct {
	ID        int64      `json:"id"`
	Username  string     `json:"username"`
	Email     string     `json:"email"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	MaxUses   int        `json:"max_uses"`
	UseCount  int        `json:"use_count"`
	Revoked   bool       `json:"revoked"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	UsedBy    int64      `json:"used_by,omitempty"`
}

func userInviteAPIValue(invite *service.Invite) apiUserInvite {
	return apiUserInvite{
		ID:        invite.ID,
		Username:  invite.Username,
		Email:     invite.Email,
		CreatedAt: invite.CreatedAt,
		ExpiresAt: invite.ExpiresAt,
		MaxUses:   invite.MaxUses,
		UseCount:  invite.UseCount,
		Revoked:   invite.Revoked,
		UsedAt:    invite.UsedAt,
		UsedBy:    invite.UsedBy,
	}
}

// APICreateUserInvite creates a single-use invite bound to an admin-selected username.
func (h *AdminHandler) APICreateUserInvite(w http.ResponseWriter, r *http.Request) {
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	var req struct {
		Username  string     `json:"username"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := validate.ValidateUsername(req.Username, false); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	ttl := h.cfg.Server.Users.Registration.InviteExpirationDuration()
	if req.ExpiresAt != nil {
		ttl = time.Until(*req.ExpiresAt)
		if ttl <= 0 {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	actor := apiActorID(r)
	createdBy := int64(0)
	if actor != nil {
		createdBy = *actor
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration, Username: req.Username,
		CreatedBy: createdBy, TTL: ttl, MaxUses: 1,
	})
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, actor, "audit.user_invite_token_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "kind=user_registration")
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id": strconv.FormatInt(invite.ID, 10), "code": code, "username": invite.Username,
		"expires_at": invite.ExpiresAt, "max_uses": 1,
	})
}

// APIUserInvites lists active user-registration invites for Server Admins.
func (h *AdminHandler) APIUserInvites(w http.ResponseWriter, r *http.Request) {
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	invites, err := h.inviteService.ListInvitesByKind(r.Context(), service.InviteKindUserRegistration, 0)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	data := make([]apiUserInvite, 0, len(invites))
	for _, invite := range invites {
		data = append(data, userInviteAPIValue(invite))
	}
	respondJSON(w, http.StatusOK, data)
}

// APIGetUserInvite returns the state of a stored user-registration invite.
func (h *AdminHandler) APIGetUserInvite(w http.ResponseWriter, r *http.Request) {
	invite, ok := h.loadAPIUserInvite(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, userInviteAPIValue(invite))
}

// APIRevokeUserInvite revokes a stored user-registration invite.
func (h *AdminHandler) APIRevokeUserInvite(w http.ResponseWriter, r *http.Request) {
	invite, ok := h.loadAPIUserInvite(w, r)
	if !ok {
		return
	}
	if err := h.inviteService.RevokeInvite(r.Context(), invite.ID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, apiActorID(r), "user_invite_revoke", "invite:"+strconv.FormatInt(invite.ID, 10), "")
	respondJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (h *AdminHandler) loadAPIUserInvite(w http.ResponseWriter, r *http.Request) (*service.Invite, bool) {
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return nil, false
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return nil, false
	}
	invite, err := h.inviteService.GetInviteByID(r.Context(), id)
	if err != nil || invite.Kind != service.InviteKindUserRegistration {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return nil, false
	}
	return invite, true
}
