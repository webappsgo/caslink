package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
)

func (h *AdminHandler) ConfigModerationUserPasswordReset(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		http.NotFound(w, r)
		return
	}
	if r.ParseForm() != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), userID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !user.EmailVerified {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "errors.conflict"))
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if !validModerationResetReason(reason) {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "errors.invalid_format"))
		return
	}
	if err := h.sendModeratedUserPasswordReset(r, user.Email); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.password_reset_sent", "user:"+strconv.FormatInt(userID, 10), "reason="+reason)
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d", h.basePath(), userID), http.StatusSeeOther)
}

func (h *AdminHandler) APISendModeratedUserPasswordReset(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || userID < 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_USER_ID", i18n.Tr(r, "errors.invalid_format"))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	var body struct {
		Reason string `json:"reason"`
	}
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	if !validModerationResetReason(body.Reason) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "errors.invalid_format"))
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), userID)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "USER_NOT_FOUND", i18n.Tr(r, "errors.not_found"))
		return
	}
	if !user.EmailVerified {
		jsonAdminErr(w, http.StatusConflict, "EMAIL_NOT_VERIFIED", i18n.Tr(r, "errors.conflict"))
		return
	}
	if err := h.sendModeratedUserPasswordReset(r, user.Email); err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, adminActorID(r), "user.password_reset_sent", "user:"+strconv.FormatInt(userID, 10), "reason="+body.Reason)
	_ = writeIndentedJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]bool{"sent": true}})
}

func (h *AdminHandler) sendModeratedUserPasswordReset(r *http.Request, email string) error {
	if h.emailService == nil || !h.emailService.SMTPConfigured() {
		return errors.New("email unavailable")
	}
	token, err := h.authService.CreateAdminPasswordResetToken(r.Context(), email)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("user account not found")
	}
	link := requestBaseURL(r, h.cfg) + "/server/auth/password/reset/" + url.PathEscape(token)
	return h.emailService.SendAdminPasswordReset(email, link, requestTimestamp(r, time.Now()))
}

func validModerationResetReason(reason string) bool {
	n := utf8.RuneCountInString(reason)
	return n >= 10 && n <= 500
}
