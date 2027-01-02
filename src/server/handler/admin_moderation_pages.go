package handler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

// ConfigModerationUserDetail renders a masked profile and active sessions for
// one regular user.
func (h *AdminHandler) ConfigModerationUserDetail(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	moderationActivity, err := h.userAdminService.GetModerationUserActivity(r.Context(), id, time.Now())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	currentRole := moderationActivity.Role
	roles, err := h.userRoleService.List(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	var roleOptions strings.Builder
	for _, role := range roles {
		selected := ""
		if role.Name == currentRole {
			selected = " selected"
		}
		_, _ = fmt.Fprintf(&roleOptions, `<option value="%s"%s>%s</option>`, template.HTMLEscapeString(role.Name), selected, template.HTMLEscapeString(role.Name))
	}
	profile, err := h.authService.GetUserByUsername(r.Context(), user.Username)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sessions, err := h.authService.GetUserSessions(r.Context(), id, "user")
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	avatarURL := jsonutil.SanitizeText(avatarURLsForRequest(r, service.AvatarSettings{Type: profile.AvatarType, URL: profile.AvatarURL}, profile.Email, "user", profile.ID)["128"], "url")
	var sessionRows strings.Builder
	for _, session := range sessions {
		_, _ = fmt.Fprintf(&sessionRows, `<tr><td><time datetime="%s">%s</time></td><td><time datetime="%s">%s</time></td></tr>`,
			template.HTMLEscapeString(session.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00")),
			template.HTMLEscapeString(requestTimestamp(r, session.CreatedAt)),
			template.HTMLEscapeString(session.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00")),
			template.HTMLEscapeString(requestTimestamp(r, session.ExpiresAt)))
	}
	if len(sessions) == 0 {
		sessionRows.WriteString(`<tr><td colspan="2">` + template.HTMLEscapeString(i18n.Tr(r, "pages.no_sessions")) + `</td></tr>`)
	}
	var loginRows strings.Builder
	for _, event := range moderationActivity.LoginEvents {
		resultKey := "admin.user_detail.login_failure"
		if event.Result == "success" {
			resultKey = "admin.user_detail.login_success"
		}
		_, _ = fmt.Fprintf(&loginRows, `<tr><td>%s</td><td><time datetime="%s">%s</time></td></tr>`,
			template.HTMLEscapeString(i18n.Tr(r, resultKey)),
			template.HTMLEscapeString(event.CreatedAt.UTC().Format(time.RFC3339)),
			template.HTMLEscapeString(requestTimestamp(r, event.CreatedAt)))
	}
	if len(moderationActivity.LoginEvents) == 0 {
		loginRows.WriteString(`<tr><td colspan="2">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.no_login_activity")) + `</td></tr>`)
	}
	var apiRequestRows strings.Builder
	for _, count := range moderationActivity.APIRequests {
		_, _ = fmt.Fprintf(&apiRequestRows, `<tr><td>%s</td><td>%d</td></tr>`,
			template.HTMLEscapeString(count.Day), count.Requests)
	}
	if len(moderationActivity.APIRequests) == 0 {
		apiRequestRows.WriteString(`<tr><td colspan="2">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.no_api_requests")) + `</td></tr>`)
	}
	status := i18n.Tr(r, "admin.user_list.active")
	action := "disable"
	actionLabel := i18n.Tr(r, "admin.user_list.suspend")
	if user.Suspended {
		status = i18n.Tr(r, "admin.user_list.suspended")
		action = "enable"
		actionLabel = i18n.Tr(r, "admin.user_list.activate")
	}
	var deletedAt sql.NullTime
	deletedCtx, cancelDeleted := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancelDeleted()
	if err := h.store.UsersDB.QueryRowContext(deletedCtx, `SELECT deleted_at FROM users WHERE id=?`, id).Scan(&deletedAt); err != nil {
		http.NotFound(w, r)
		return
	}
	if deletedAt.Valid {
		status = i18n.Tr(r, "users.moderation.delete_user")
	}
	var actionControls string
	if !deletedAt.Valid {
		actionControls = fmt.Sprintf(`<section class="card"><h2>%s</h2><form method="post" action="%s/moderation/users/%d/%s">
<input type="hidden" name="csrf_token" value="%s"><button class="btn btn-primary" type="submit">%s</button></form></section>
<section class="card"><h2>%s</h2><form method="post" action="%s/moderation/users/%d/sessions/revoke">
<input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>
<h3>%s: %s</h3><form method="post" action="%s/moderation/users/%d/role">
<input type="hidden" name="csrf_token" value="%s"><label for="moderation-user-role">%s</label>
<select id="moderation-user-role" name="role">%s</select><button class="btn btn-secondary" type="submit">%s</button></form></section>`,
			template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.actions")), h.basePath(), user.ID, action,
			template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(actionLabel),
			template.HTMLEscapeString(i18n.Tr(r, "pages.active_sessions")), h.basePath(), user.ID,
			template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "users.moderation.revoke_sessions")),
			template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.role")), template.HTMLEscapeString(currentRole), h.basePath(), user.ID,
			template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.role")), roleOptions.String(),
			template.HTMLEscapeString(i18n.Tr(r, "common.save")))
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s: %s</h1>
<p><a href="%s/moderation/users">%s</a></p>
<img src="%s" alt="%s" width="128" height="128" loading="lazy">
<section class="card"><h2>%s</h2><dl>
<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>
<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd class="break-anywhere">%s</dd>
<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>
<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>
</dl></section>
<section class="card"><h2>%s</h2><p>%s: %s</p>
<h3>%s</h3><div class="table-wrapper"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div></section>
<section class="card"><h2>%s</h2><div class="table-wrapper"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div></section>
<section class="card"><h2>%s</h2><div class="table-wrapper"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div></section>
%s`,
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.title")), template.HTMLEscapeString(user.Username),
		h.basePath(), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.back")),
		template.HTMLEscapeString(avatarURL), template.HTMLEscapeString(i18n.Tr(r, "users.profile.avatar")),
		template.HTMLEscapeString(i18n.Tr(r, "users.profile.title")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.username")), template.HTMLEscapeString(user.Username),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.email")), template.HTMLEscapeString(jsonutil.SanitizeText(user.Email, "email")),
		template.HTMLEscapeString(i18n.Tr(r, "users.profile.name")), template.HTMLEscapeString(jsonutil.SanitizeText(moderationValue(profile.DisplayName), "message")),
		template.HTMLEscapeString(i18n.Tr(r, "users.profile.bio")), template.HTMLEscapeString(jsonutil.SanitizeText(moderationValue(profile.Bio), "message")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.role")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.regular_user")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.status")), template.HTMLEscapeString(status),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.email_verified")), template.HTMLEscapeString(i18n.Tr(r, map[bool]string{true: "common.yes", false: "common.no"}[user.EmailVerified])),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.created")), template.HTMLEscapeString(requestTimestamp(r, user.CreatedAt)),
		template.HTMLEscapeString(i18n.Tr(r, "users.profile.security")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.totp_enabled")), template.HTMLEscapeString(i18n.Tr(r, map[bool]string{true: "common.yes", false: "common.no"}[user.TOTPEnabled])),
		template.HTMLEscapeString(i18n.Tr(r, "pages.active_sessions")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.created")), template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.expires")),
		sessionRows.String(),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.login_history")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.login_result")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.created")), loginRows.String(),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.api_requests_daily")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.api_request_day")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.api_request_count")), apiRequestRows.String(),
		actionControls)
	if !deletedAt.Valid {
		content += fmt.Sprintf(`<section class="card"><h2>%s</h2><form method="post" action="%s/moderation/users/%d/password-reset"><input type="hidden" name="csrf_token" value="%s"><label for="password-reset-reason">%s</label><textarea id="password-reset-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-secondary" type="submit">%s</button></form></section>`, template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.password_reset_title")), template.HTMLEscapeString(h.basePath()), user.ID, template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.reason")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_detail.send_reset_link")))
		content += fmt.Sprintf(`<section class="card"><h2>%s</h2><p>%s</p><form method="post" action="%s/moderation/users/%d/delete"><input type="hidden" name="csrf_token" value="%s"><label for="delete-user-confirm">%s</label><input id="delete-user-confirm" name="confirm" required autocomplete="off" placeholder="%s"><label for="delete-user-reason">%s</label><textarea id="delete-user-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-danger" type="submit">%s</button></form></section>`,
			template.HTMLEscapeString(i18n.Tr(r, "users.moderation.delete_user")),
			template.HTMLEscapeString(i18n.Tr(r, "common.confirm")),
			template.HTMLEscapeString(h.basePath()), user.ID,
			template.HTMLEscapeString(csrfTokenFromRequest(r)),
			template.HTMLEscapeString(i18n.Tr(r, "common.confirm")), template.HTMLEscapeString(user.Username),
			template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.reason")),
			template.HTMLEscapeString(i18n.Tr(r, "users.moderation.delete_user")))
		if user.TOTPEnabled {
			content += fmt.Sprintf(`<section class="card"><h2>%s</h2><form method="post" action="%s/moderation/users/%d/2fa/disable">
<input type="hidden" name="csrf_token" value="%s"><label for="disable-user-mfa-confirm">%s</label>
<input id="disable-user-mfa-confirm" name="confirm" required autocomplete="off" placeholder="%s">
<label for="disable-user-mfa-reason">%s</label><textarea id="disable-user-mfa-reason" name="reason" minlength="10" maxlength="500" required></textarea>
<button class="btn btn-danger" type="submit">%s</button></form></section>`,
				template.HTMLEscapeString(i18n.Tr(r, "auth.2fa_disable")),
				template.HTMLEscapeString(h.basePath()), user.ID,
				template.HTMLEscapeString(csrfTokenFromRequest(r)),
				template.HTMLEscapeString(i18n.Tr(r, "common.confirm")),
				template.HTMLEscapeString(i18n.Tr(r, "auth.username")),
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.reason")),
				template.HTMLEscapeString(i18n.Tr(r, "auth.2fa_disable")))
		}
	}
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func moderationValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// ConfigModerationUserDisablePage renders the no-JavaScript disable form.
func (h *AdminHandler) ConfigModerationUserDisablePage(w http.ResponseWriter, r *http.Request) {
	h.renderModerationUserStatePage(w, r, false)
}

// ConfigModerationUserEnablePage renders the no-JavaScript enable form.
func (h *AdminHandler) ConfigModerationUserEnablePage(w http.ResponseWriter, r *http.Request) {
	h.renderModerationUserStatePage(w, r, true)
}

func (h *AdminHandler) renderModerationUserStatePage(w http.ResponseWriter, r *http.Request, enable bool) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	action, label := "disable", i18n.Tr(r, "admin.user_list.suspend")
	if enable {
		action, label = "enable", i18n.Tr(r, "admin.user_list.activate")
	}
	path := fmt.Sprintf("%s/moderation/users/%d/%s", h.basePath(), id, action)
	content := `<section class="card"><h1 class="page-title">` + template.HTMLEscapeString(label) + `</h1><p>` + template.HTMLEscapeString(user.Username) + `</p><form method="post" action="` + template.HTMLEscapeString(path) + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(label) + `</button> <a class="btn btn-secondary" href="` + template.HTMLEscapeString(fmt.Sprintf("%s/moderation/users/%d", h.basePath(), id)) + `">` + template.HTMLEscapeString(i18n.Tr(r, "common.cancel")) + `</a></form></section>`
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// ConfigModerationUserDisable disables a regular user and revokes active
// sessions before redirecting back to the detail page.
func (h *AdminHandler) ConfigModerationUserDisable(w http.ResponseWriter, r *http.Request) {
	h.configModerationUserState(w, r, false)
}

// ConfigModerationUserEnable restores a disabled regular user.
func (h *AdminHandler) ConfigModerationUserEnable(w http.ResponseWriter, r *http.Request) {
	h.configModerationUserState(w, r, true)
}

// ConfigModerationUserSessionsRevoke ends every session for a moderated user.
func (h *AdminHandler) ConfigModerationUserSessionsRevoke(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	revoked, err := h.userAdminService.RevokeUserSessions(r.Context(), id)
	if errors.Is(err, service.ErrAdminUserNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.sessions_revoked", "user:"+strconv.FormatInt(id, 10), "revoked="+strconv.FormatInt(revoked, 10))
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d", h.basePath(), id), http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationUserDisableTOTP(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	for key, values := range r.PostForm {
		if key != "confirm" && key != "reason" && key != "csrf_token" || len(values) != 1 {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
	}
	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil || user.Deleted {
		http.NotFound(w, r)
		return
	}
	if r.PostForm.Get("confirm") != user.Username {
		http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusUnprocessableEntity)
		return
	}
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	if length := utf8.RuneCountInString(reason); length < 10 || length > 500 {
		http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusUnprocessableEntity)
		return
	}
	username, email, revoked, err := h.userAdminService.DisableUserMFA(r.Context(), id)
	if errors.Is(err, service.ErrAdminUserMFAInactive) {
		http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		return
	}
	if errors.Is(err, service.ErrAdminUserNotFound) || errors.Is(err, service.ErrAdminUserDeleted) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, &admin.ID, "user.mfa_disabled", "user:"+strconv.FormatInt(id, 10), "reason="+reason+";disabled_by=admin;revoked_sessions="+strconv.FormatInt(revoked, 10))
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	if h.emailService != nil && email != "" {
		if err := h.emailService.SendTwoFactorDisabled(email, username, "admin", realClientIP(r), requestTimestamp(r, time.Now())); err != nil {
			log.Print("admin moderation two-factor disable notification failed")
		}
	}
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d?mfa_disabled=1", h.basePath(), id), http.StatusSeeOther)
}

// ConfigModerationUserRole assigns an existing role to a moderated user.
func (h *AdminHandler) ConfigModerationUserRole(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || strings.TrimSpace(r.FormValue("role")) == "" {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
		return
	}
	role := strings.TrimSpace(r.FormValue("role"))
	previous, err := h.userAdminService.AssignUserRole(r.Context(), id, role)
	if errors.Is(err, service.ErrAdminUserNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, service.ErrRoleNotFound) {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.role_changed", "user:"+strconv.FormatInt(id, 10), "old_role="+previous+";new_role="+role+";changed_by="+admin.Username)
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d", h.basePath(), id), http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationUserDelete(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if r.FormValue("confirm") != user.Username || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	purgeAfter, err := h.userAdminService.DeleteUser(r.Context(), id, user.Username, reason)
	var ownershipErr *service.OrgOwnershipTransferRequiredError
	if errors.As(err, &ownershipErr) {
		items := strings.Builder{}
		for _, slug := range ownershipErr.Slugs {
			path := h.basePath() + "/moderation/orgs/" + url.PathEscape(slug)
			items.WriteString(`<li><a href="` + template.HTMLEscapeString(path) + `">` + template.HTMLEscapeString(slug) + `</a></li>`)
		}
		content := fmt.Sprintf(`<section class="section-card" aria-labelledby="ownership-transfer-required"><h2 id="ownership-transfer-required">%s</h2><ul>%s</ul></section>`, template.HTMLEscapeString(i18n.Tr(r, "admin.moderation_user.org_ownership_transfer_required")), items.String())
		w.WriteHeader(http.StatusConflict)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", template.HTML(content), "", "")
		return
	}
	if errors.Is(err, service.ErrAdminUserDeleted) {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusConflict)
		return
	}
	if errors.Is(err, service.ErrAdminUserNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.deleted", "user:"+strconv.FormatInt(id, 10), "reason="+reason)
	setClearSiteDataHeader(w, clearSiteDataAccountDeletion)
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d?deleted=1&purge_after=%s", h.basePath(), id, url.QueryEscape(purgeAfter.UTC().Format(time.RFC3339))), http.StatusSeeOther)
}

func (h *AdminHandler) configModerationUserState(w http.ResponseWriter, r *http.Request, enable bool) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	action := "user.suspended"
	if enable {
		_, err = h.userAdminService.EnableUser(r.Context(), id)
		action = "user.unsuspended"
	} else {
		err = h.userAdminService.DisableUser(r.Context(), id)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	details := "unsuspended_by=" + admin.Username
	if !enable {
		details = "suspended_by=" + admin.Username + ";reason="
	}
	h.recordAudit(r, &admin.ID, action, "user:"+strconv.FormatInt(id, 10), details)
	if !enable {
		setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	}
	http.Redirect(w, r, fmt.Sprintf("%s/moderation/users/%d", h.basePath(), id), http.StatusSeeOther)
}
