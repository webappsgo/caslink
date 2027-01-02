package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

// AdminServerAdmins renders only the current administrator's identity and the
// aggregate administrator count, as required by the Server Admin privacy rule.
func (h *AdminHandler) AdminServerAdmins(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	count, err := h.authService.AdminCount(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.admins.title"), "/admins", "", "", i18n.Tr(r, "admin.admins.load_failed"))
		return
	}
	lang := i18n.LangFromContext(r.Context())
	base := template.HTMLEscapeString(h.basePath())
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<section class="section-card" aria-labelledby="admin-account-title">
<h2 id="admin-account-title">%s</h2>
<p><strong>%s</strong> %s</p>
<p><strong>%s</strong> %d</p>
<p class="help-text">%s</p>
</section>
<section class="section-card" aria-labelledby="admin-invite-title">
<h2 id="admin-invite-title">%s</h2>
<form method="post" action="%s/admins/invite">
<input type="hidden" name="csrf_token" value="%s">
<label for="admin-invite-expires-at">%s</label>
<input id="admin-invite-expires-at" name="expires_at" type="text" autocomplete="off" aria-describedby="admin-invite-expiry-help">
<p id="admin-invite-expiry-help" class="help-text">%s</p>
<label for="admin-invite-max-uses">%s</label>
<input id="admin-invite-max-uses" name="max_uses" type="number" min="0" max="100" value="1" inputmode="numeric">
<p class="help-text">%s</p>
<button class="btn btn-primary" type="submit">%s</button>
</form>
</section>
<section class="section-card" aria-labelledby="admin-manage-title">
<h2 id="admin-manage-title">%s</h2>
<form method="post" action="%s/admins/manage">
<input type="hidden" name="csrf_token" value="%s">
<label for="admin-manage-username">%s</label>
<input id="admin-manage-username" name="username" autocomplete="off" required>
<label for="admin-manage-action">%s</label>
<select id="admin-manage-action" name="action" required>
<option value="disable">%s</option>
<option value="enable">%s</option>
<option value="delete">%s</option>
</select>
<label for="admin-manage-reason">%s</label>
<textarea id="admin-manage-reason" name="reason" minlength="10" maxlength="500" rows="3"></textarea>
<label for="admin-manage-confirm">%s</label>
<input id="admin-manage-confirm" name="confirm" autocomplete="off">
<button class="btn btn-secondary" type="submit">%s</button>
</form>
</section>
%s`,
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.title")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.your_account")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.your_account")),
		template.HTMLEscapeString(admin.Username),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.total_admins")),
		count,
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.privacy_note")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_new")), base,
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_expires")),
		template.HTMLEscapeString(i18n.T(lang, "common.optional"))+" (RFC 3339)",
		template.HTMLEscapeString(i18n.T(lang, "admin_config.ui.max_uses")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_password_note")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.generate_invite")),
		template.HTMLEscapeString(i18n.T(lang, "pages.manage")), base,
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.T(lang, "pages.username")),
		template.HTMLEscapeString(i18n.T(lang, "common.actions")),
		template.HTMLEscapeString(i18n.T(lang, "admin_auth_providers.disable")),
		template.HTMLEscapeString(i18n.T(lang, "admin_auth_providers.enable")),
		template.HTMLEscapeString(i18n.T(lang, "common.delete")),
		template.HTMLEscapeString(i18n.T(lang, "admin_config.ui.reason")),
		template.HTMLEscapeString(i18n.T(lang, "common.confirm")),
		template.HTMLEscapeString(i18n.T(lang, "common.submit")),
		h.adminInviteHistoryHTML(r, admin, lang),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.admins.title"), "/admins", template.HTML(content), "", "")
}

// AdminServerInvitePage creates a Server Admin invite and displays its URL once.
func (h *AdminHandler) AdminServerInvitePage(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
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
	lang := i18n.LangFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		h.renderAdminInviteError(w, r, http.StatusBadRequest, i18n.T(lang, "admin_config.invalid_form"))
		return
	}
	for key, values := range r.PostForm {
		if key != "expires_at" && key != "max_uses" && key != "csrf_token" || len(values) != 1 {
			h.renderAdminInviteError(w, r, http.StatusBadRequest, i18n.T(lang, "admin_config.invalid_form"))
			return
		}
	}
	duration := time.Duration(0)
	expiresAt := strings.TrimSpace(r.PostForm.Get("expires_at"))
	if expiresAt != "" {
		parsed, err := time.Parse(time.RFC3339, expiresAt)
		_, offset := parsed.Zone()
		if err != nil || offset != 0 || !parsed.After(time.Now()) {
			h.renderAdminInviteError(w, r, http.StatusBadRequest, i18n.T(lang, "admin_config.invalid_form"))
			return
		}
		duration = time.Until(parsed)
	}
	maxUses := 1
	if value := strings.TrimSpace(r.PostForm.Get("max_uses")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 || parsed > 100 {
			h.renderAdminInviteError(w, r, http.StatusBadRequest, i18n.T(lang, "admin_config.invalid_form"))
			return
		}
		maxUses = parsed
	}
	if h.inviteService == nil {
		h.renderAdminInviteError(w, r, http.StatusServiceUnavailable, i18n.T(lang, "errors.maintenance_mode"))
		return
	}
	serviceMaxUses := maxUses
	if maxUses == 0 {
		serviceMaxUses = -1
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind: service.InviteKindAdminRegistration, CreatedBy: admin.ID,
		TTL: duration, MaxUses: serviceMaxUses,
	})
	if err != nil {
		h.renderAdminInviteError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin_config.save_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "audit.admin_invite_token_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "max_uses="+strconv.Itoa(maxUses))
	inviteURL := requestBaseURL(r, h.cfg) + "/server/auth/invite/server/" + code
	uses := strconv.Itoa(invite.MaxUses)
	if invite.MaxUses == 0 {
		uses = i18n.T(lang, "admin.admins.unlimited_uses")
	}
	expires := i18n.T(lang, "admin.admins.invite_never_expires")
	if invite.HasExpiry {
		expires = invite.ExpiresAt.UTC().Format(time.RFC3339)
	}
	base := template.HTMLEscapeString(h.basePath())
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p role="status">%s</p>
<p><label for="admin-invite-url">%s</label></p>
<textarea id="admin-invite-url" class="long-string" rows="3" readonly>%s</textarea>
<p class="help-text">%s: %s</p>
<p class="help-text">%s: %s</p>
<p><a class="btn btn-primary" href="%s/admins">%s</a></p>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_title")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_created")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_url")),
		template.HTMLEscapeString(jsonutil.SanitizeText(inviteURL, "url")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_uses")), template.HTMLEscapeString(uses),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_expires_at")), template.HTMLEscapeString(expires), base,
		template.HTMLEscapeString(i18n.T(lang, "common.done")),
	)
	content += h.adminInviteHistoryHTML(r, admin, lang)
	w.WriteHeader(http.StatusOK)
	h.adminLayout(w, r, i18n.Tr(r, "admin.admins.invite_title"), "/admins", template.HTML(content), "", "")
}

func (h *AdminHandler) renderAdminInviteError(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	base := template.HTMLEscapeString(h.basePath())
	lang := i18n.LangFromContext(r.Context())
	w.WriteHeader(status)
	content := `<p><a class="btn btn-secondary" href="` + base + `/admins">` + template.HTMLEscapeString(i18n.T(lang, "common.back")) + `</a></p>`
	h.adminLayout(w, r, i18n.Tr(r, "admin.admins.invite_title"), "/admins", template.HTML(content), "", errMsg)
}
