package handler

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) adminInviteHistoryHTML(r *http.Request, admin *service.Admin, lang string) string {
	if admin == nil || h.inviteService == nil {
		return ""
	}
	invites, err := h.inviteService.ListInviteHistoryByCreator(r.Context(), service.InviteKindAdminRegistration, admin.ID)
	if err != nil {
		return `<section class="section-card" aria-labelledby="admin-invite-history-error"><h2 id="admin-invite-history-error">` + template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_history")) + `</h2><p role="alert">` + template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_history_error")) + `</p></section>`
	}
	var rows strings.Builder
	now := time.Now().UTC()
	for _, invite := range invites {
		status := adminInviteStatus(invite, now)
		expires := i18n.T(lang, "admin.admins.invite_never_expires")
		expiresDateTime := ""
		if invite.HasExpiry {
			expires = requestTimestamp(r, invite.ExpiresAt)
			expiresDateTime = invite.ExpiresAt.Format(time.RFC3339)
		}
		fmt.Fprintf(&rows, `<tr><td>%d</td><td>%s</td><td>%d / %s</td><td><time datetime="%s">%s</time></td><td><time datetime="%s">%s</time></td><td>`,
			invite.ID, template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_status_"+status)), invite.UseCount,
			inviteMaxUsesLabel(invite.MaxUses, lang), template.HTMLEscapeString(invite.CreatedAt.Format(time.RFC3339)),
			template.HTMLEscapeString(invite.CreatedAt.Format(time.DateTime)), template.HTMLEscapeString(expiresDateTime),
			template.HTMLEscapeString(expires))
		if status == "active" {
			fmt.Fprintf(&rows, `<form method="post" action="%s/admins/invites/%d/revoke"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`,
				template.HTMLEscapeString(h.basePath()), invite.ID, template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_revoke")))
		}
		rows.WriteString("</td></tr>")
	}
	if len(invites) == 0 {
		rows.WriteString(`<tr><td colspan="6">` + template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_history_empty")) + `</td></tr>`)
	}
	return fmt.Sprintf(`<section class="section-card" aria-labelledby="admin-invite-history"><h2 id="admin-invite-history">%s</h2><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div></section>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_history")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_id")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_status")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_uses")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_created_at")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_expires_at")),
		template.HTMLEscapeString(i18n.T(lang, "admin.admins.invite_actions")), rows.String())
}

func inviteMaxUsesLabel(maxUses int, lang string) string {
	if maxUses == 0 {
		return i18n.T(lang, "admin.admins.unlimited_uses")
	}
	return strconv.Itoa(maxUses)
}

// AdminServerInviteRevoke handles the CSRF-protected browser form for an
// administrator's own invitation.
func (h *AdminHandler) AdminServerInviteRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if h.inviteService == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || len(r.PostForm) > 0 && (len(r.PostForm) != 1 || r.PostForm.Get("csrf_token") == "") {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if err := h.inviteService.RevokeInviteByCreator(r.Context(), id, service.InviteKindAdminRegistration, admin.ID); err != nil {
		if errors.Is(err, service.ErrInviteInvalid) {
			http.NotFound(w, r)
			return
		}
		h.adminLayout(w, r, i18n.Tr(r, "admin.admins.invite_title"), "/admins", "", "", i18n.Tr(r, "admin.admins.invite_revoke_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "admin_invite_revoked", fmt.Sprintf("invite:%d", id), "")
	http.Redirect(w, r, h.basePath()+"/admins", http.StatusSeeOther)
}
