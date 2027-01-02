package handler

import (
	"encoding/json"
	"io"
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
	Status    string     `json:"status"`
	Username  string     `json:"username"`
	Role      string     `json:"role"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	MaxUses   int        `json:"max_uses"`
	UseCount  int        `json:"use_count"`
	Revoked   bool       `json:"revoked"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	UsedBy    int64      `json:"used_by,omitempty"`
}

// UserInviteSummary is one user-registration invite listed to a Server Admin.
type UserInviteSummary = apiUserInvite

// UserInviteCreatedResponse is the one-time response that issues a user invite.
type UserInviteCreatedResponse struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
}

func userInviteAPIValue(invite *service.Invite, now time.Time) apiUserInvite {
	return apiUserInvite{
		ID:        invite.ID,
		Status:    adminInviteStatus(invite, now),
		Username:  invite.Username,
		Role:      invite.Role,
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
		Role      string     `json:"role"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := validate.ValidateUsernameWithCustomNames(req.Username, false, h.cfg.Server.Users.ReservedNames); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	roleID := strings.TrimSpace(req.Role)
	if roleID == "" {
		roleID = "user"
	}
	if _, err := h.userRoleService.Get(r.Context(), roleID); err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	ttl := h.cfg.Server.Users.Registration.InviteExpirationDuration()
	var expiresAt *time.Time
	if req.ExpiresAt != nil {
		if !req.ExpiresAt.After(time.Now()) || req.ExpiresAt.After(time.Now().Add(7*24*time.Hour)) {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
			return
		}
		expiresAt = req.ExpiresAt
	}
	actor := apiActorID(r)
	createdBy := int64(0)
	if actor != nil {
		createdBy = *actor
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration, Username: req.Username,
		Role: roleID, CreatedBy: createdBy, TTL: ttl, ExpiresAt: expiresAt, MaxUses: 1,
	})
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, actor, "audit.user_invite_token_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "kind=user_registration")
	w.Header().Set("Cache-Control", "no-store")
	respondJSON(w, http.StatusCreated, UserInviteCreatedResponse{
		ID: strconv.FormatInt(invite.ID, 10), Code: code, Username: invite.Username, Role: invite.Role,
		ExpiresAt: invite.ExpiresAt, MaxUses: 1,
	})
}

// APIUserInvites lists user-registration invite history for Server Admins.
func (h *AdminHandler) APIUserInvites(w http.ResponseWriter, r *http.Request) {
	if h.inviteService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	invites, err := h.inviteService.ListInviteHistoryByKind(r.Context(), service.InviteKindUserRegistration)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	data := make([]apiUserInvite, 0, len(invites))
	now := time.Now().UTC()
	for _, invite := range invites {
		data = append(data, userInviteAPIValue(invite, now))
	}
	respondJSON(w, http.StatusOK, data)
}

// APIGetUserInvite returns the state of a stored user-registration invite.
func (h *AdminHandler) APIGetUserInvite(w http.ResponseWriter, r *http.Request) {
	invite, ok := h.loadAPIUserInvite(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, userInviteAPIValue(invite, time.Now().UTC()))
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
	respondJSON(w, http.StatusOK, InviteRevokedResponse{Status: "revoked"})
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
