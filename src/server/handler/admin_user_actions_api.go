package handler

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) APIRevokeModeratedUserSessions(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_USER_ID", "User ID is invalid.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1))
	if err != nil || len(body) != 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_BODY", "This action does not accept a request body.")
		return
	}
	revoked, err := h.userAdminService.RevokeUserSessions(r.Context(), userID)
	if errors.Is(err, service.ErrAdminUserNotFound) {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SESSION_REVOKE_FAILED", "Unable to revoke user sessions.")
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.sessions_revoked", "user:"+strconv.FormatInt(userID, 10), "revoked="+strconv.FormatInt(revoked, 10))
	setClearSiteDataHeader(w, h.cfg.Web.Headers, clearSiteDataSessionRevocation)
	jsonAdminOK(w, map[string]int64{"revoked": revoked})
}

func (h *AdminHandler) APIDeleteModeratedUser(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_USER_ID", "User ID is invalid.")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	var body struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request must contain confirm, username, and reason.")
		return
	}
	if !body.Confirm || len([]rune(body.Reason)) < 10 || len([]rune(body.Reason)) > 500 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "Confirm deletion and provide a 10–500 character reason.")
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), userID)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if body.Username != user.Username {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "The typed username does not match.")
		return
	}
	purgeAfter, err := h.userAdminService.DeleteUser(r.Context(), userID, body.Username, strings.TrimSpace(body.Reason))
	var ownershipErr *service.OrgOwnershipTransferRequiredError
	if errors.As(err, &ownershipErr) {
		jsonAdminErrWithDetails(w, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", i18n.Tr(r, "admin.moderation_user.org_ownership_transfer_required"), map[string][]string{"owned_orgs": ownershipErr.Slugs})
		return
	}
	if errors.Is(err, service.ErrAdminUserDeleted) {
		jsonAdminErr(w, http.StatusConflict, "USER_ALREADY_DELETED", "User is already deleted.")
		return
	}
	if errors.Is(err, service.ErrAdminUserNotFound) {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "USER_DELETE_FAILED", "Unable to delete user.")
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.deleted", "user:"+strconv.FormatInt(userID, 10), "reason="+strings.TrimSpace(body.Reason))
	setClearSiteDataHeader(w, h.cfg.Web.Headers, clearSiteDataAccountDeletion)
	_ = writeIndentedJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"id": strconv.FormatInt(userID, 10), "status": "deleted", "purge_after": purgeAfter.UTC().Format("2006-01-02T15:04:05Z")}})
}

func (h *AdminHandler) APIAssignModeratedUserRole(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_USER_ID", "User ID is invalid.")
		return
	}
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body == nil || len(body) != 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request must contain only a role field.")
		return
	}
	var role string
	if raw, ok := body["role"]; !ok || json.Unmarshal(raw, &role) != nil || strings.TrimSpace(role) == "" {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "An existing role name is required.")
		return
	}
	role = strings.TrimSpace(role)
	previous, err := h.userAdminService.AssignUserRole(r.Context(), userID, role)
	if errors.Is(err, service.ErrAdminUserDeleted) {
		jsonAdminErr(w, http.StatusConflict, "USER_ALREADY_DELETED", "Deleted users cannot be changed.")
		return
	}
	if errors.Is(err, service.ErrAdminUserNotFound) {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if errors.Is(err, service.ErrRoleNotFound) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "Role does not exist.")
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "ROLE_UPDATE_FAILED", "Unable to update user role.")
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.role_changed", "user:"+strconv.FormatInt(userID, 10), "old_role="+previous+";new_role="+role+";changed_by="+h.auditAdminUsername(r, actor))
	jsonAdminOK(w, map[string]any{"id": userID, "old_role": previous, "role": role})
}

func (h *AdminHandler) APIDisableModeratedUserTOTP(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_USER_ID", "User ID is invalid.")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	var body struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request must contain confirm, username, and reason.")
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	if !body.Confirm || utf8.RuneCountInString(body.Reason) < 10 || utf8.RuneCountInString(body.Reason) > 500 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "Confirm the action and provide a 10–500 character reason.")
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), userID)
	if err != nil || user.Deleted {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if body.Username != user.Username {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "The typed username does not match.")
		return
	}
	username, email, revoked, err := h.userAdminService.DisableUserMFA(r.Context(), userID)
	if errors.Is(err, service.ErrAdminUserMFAInactive) {
		jsonAdminErr(w, http.StatusConflict, "MFA_NOT_ENABLED", "The user does not have two-factor authentication enabled.")
		return
	}
	if errors.Is(err, service.ErrAdminUserDeleted) || errors.Is(err, service.ErrAdminUserNotFound) {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "MFA_DISABLE_FAILED", "Unable to disable user two-factor authentication.")
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.mfa_disabled", "user:"+strconv.FormatInt(userID, 10), "reason="+body.Reason+";disabled_by=admin;revoked_sessions="+strconv.FormatInt(revoked, 10))
	setClearSiteDataHeader(w, h.cfg.Web.Headers, clearSiteDataSessionRevocation)
	if h.emailService != nil && email != "" {
		if err := h.emailService.SendTwoFactorDisabled(email, username, "admin", realClientIP(r), requestTimestamp(r, time.Now())); err != nil {
			log.Print("admin moderation two-factor disable notification failed")
		}
	}
	jsonAdminOK(w, map[string]bool{"mfa_enabled": false})
}
