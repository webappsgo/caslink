package handler

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/validate"
)

// ConfigModerationOrgs renders the server-admin organization moderation list.
func moderationOrgStatusLabel(r *http.Request, status string) string {
	key := map[string]string{"active": "active", "disabled": "disabled"}[status]
	if key == "" {
		return i18n.Tr(r, "admin.moderation_org.status_unknown")
	}
	return i18n.Tr(r, "admin.moderation_org.status_"+key)
}

func moderationOrgVisibilityLabel(r *http.Request, visibility string) string {
	key := map[string]string{"public": "public", "private": "private"}[visibility]
	if key == "" {
		return i18n.Tr(r, "admin.moderation_org.visibility_unknown")
	}
	return i18n.Tr(r, "admin.moderation_org.visibility_"+key)
}

func (h *AdminHandler) ConfigModerationOrgs(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	organizations, err := h.orgService.ListForModeration(r.Context(), 100)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	rows := ""
	for _, organization := range organizations {
		rows += fmt.Sprintf(`<tr><td><a href="%s/moderation/orgs/%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(organization.Slug),
			template.HTMLEscapeString(organization.Name), template.HTMLEscapeString(organization.Slug),
			template.HTMLEscapeString(moderationOrgVisibilityLabel(r, organization.Visibility)), template.HTMLEscapeString(moderationOrgStatusLabel(r, organization.Status)), commonformat.Count(i18n.LangFromContext(r.Context()), int64(organization.MemberCount)),
			template.HTMLEscapeString(requestTimestamp(r, organization.CreatedAt)))
	}
	if rows == "" {
		rows = `<tr><td colspan="6">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.no_moderation_orgs")) + `</td></tr>`
	}
	content := `<h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.moderation")) + `</h1>`
	if h.cfg.Server.Orgs.NormalizedCreationMode() != "disabled" {
		content += fmt.Sprintf(`<p><a class="btn btn-primary" href="%s/moderation/orgs/new">%s</a></p>`, h.basePath(), template.HTMLEscapeString(i18n.Tr(r, "admin.nav.create_org")))
		if h.cfg.Server.Orgs.NormalizedCreationMode() == "invite" {
			content += fmt.Sprintf(`<p><a href="%s/moderation/orgs/invites">%s</a></p>`, h.basePath(), template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.title")))
		}
	}
	content += `<div class="table-wrapper"><table><thead><tr><th>` + template.HTMLEscapeString(i18n.Tr(r, "pages.organization_name")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "pages.slug")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "pages.visibility")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "common.status")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "pages.members")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "common.created")) + `</th></tr></thead><tbody>` + rows + `</tbody></table></div>`
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// ConfigModerationOrgDetail renders safe aggregate organization details.
func (h *AdminHandler) ConfigModerationOrgDetail(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	organization, err := h.orgService.GetModerationOrganization(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	csrf := template.HTMLEscapeString(csrfTokenFromRequest(r))
	stateAction, stateLabel := "disable", i18n.Tr(r, "admin.moderation_org.disable")
	if organization.Status != "active" {
		stateAction, stateLabel = "enable", i18n.Tr(r, "admin.moderation_org.enable")
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1><p><a href="%s/moderation/orgs">%s</a></p><section class="section-card"><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%d</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl><form method="post" action="%s/moderation/orgs/%s/%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form><form method="post" action="%s/moderation/orgs/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="moderation-org-confirm">%s (%s: %s)</label><input id="moderation-org-confirm" name="confirm" required><label for="moderation-org-reason">%s</label><textarea id="moderation-org-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-danger" type="submit">%s</button></form></section>`,
		template.HTMLEscapeString(organization.Name), template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(i18n.Tr(r, "admin.nav.moderation")), template.HTMLEscapeString(i18n.Tr(r, "pages.slug")), template.HTMLEscapeString(organization.Slug),
		template.HTMLEscapeString(i18n.Tr(r, "pages.owner")),
		organization.OwnerID, template.HTMLEscapeString(i18n.Tr(r, "common.status")), template.HTMLEscapeString(moderationOrgStatusLabel(r, organization.Status)),
		template.HTMLEscapeString(i18n.Tr(r, "pages.visibility")), template.HTMLEscapeString(moderationOrgVisibilityLabel(r, organization.Visibility)),
		template.HTMLEscapeString(i18n.Tr(r, "pages.description")), template.HTMLEscapeString(organization.Description),
		template.HTMLEscapeString(i18n.Tr(r, "common.created")), template.HTMLEscapeString(requestTimestamp(r, organization.CreatedAt)),
		template.HTMLEscapeString(i18n.Tr(r, "pages.members")), template.HTMLEscapeString(commonformat.Count(i18n.LangFromContext(r.Context()), int64(organization.MemberCount))),
		h.basePath(), template.HTMLEscapeString(organization.Slug), stateAction, csrf, stateLabel,
		h.basePath(), template.HTMLEscapeString(organization.Slug), csrf,
		template.HTMLEscapeString(i18n.Tr(r, "common.confirm")), template.HTMLEscapeString(i18n.Tr(r, "pages.slug")), template.HTMLEscapeString(organization.Slug),
		template.HTMLEscapeString(i18n.Tr(r, "admin.moderation_org.reason_field")), template.HTMLEscapeString(i18n.Tr(r, "admin.moderation_org.delete")))
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func (h *AdminHandler) ConfigModerationOrgCreate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.cfg.Server.Orgs.NormalizedCreationMode() == "disabled" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "slug", "name", "owner") {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	slug, name, ownerName := strings.TrimSpace(r.FormValue("slug")), strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("owner"))
	owner, err := h.authService.GetUserByUsername(r.Context(), ownerName)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	var suspended bool
	var deletedAt *time.Time
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT suspended, deleted_at FROM users WHERE id=?`, owner.ID).Scan(&suspended, &deletedAt); err != nil || suspended || deletedAt != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	if len(name) < 3 || len(name) > 40 || validate.ValidateOrgSlug(slug) != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
		return
	}
	if maximum := h.cfg.Server.Orgs.MaxPerUser; maximum > 0 {
		count, err := h.orgService.CountOwnedOrgs(r.Context(), owner.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		if count >= maximum {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
			return
		}
	}
	org, err := h.orgService.CreateOrganization(r.Context(), owner.ID, name, slug)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		} else {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
		}
		return
	}
	h.recordAudit(r, &admin.ID, "org.created", "organization:"+org.Slug, "created by administrator")
	http.Redirect(w, r, h.basePath()+"/moderation/orgs", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationOrgNew(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.cfg.Server.Orgs.NormalizedCreationMode() == "disabled" {
		http.NotFound(w, r)
		return
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1><form method="post" action="%s/moderation/orgs"><input type="hidden" name="csrf_token" value="%s"><label for="moderation-org-slug">%s</label><input id="moderation-org-slug" name="slug" required><label for="moderation-org-name">%s</label><input id="moderation-org-name" name="name" required><label for="moderation-org-owner">%s</label><input id="moderation-org-owner" name="owner" required><button class="btn btn-primary" type="submit">%s</button></form>`, template.HTMLEscapeString(i18n.Tr(r, "admin.nav.create_org")), h.basePath(), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "pages.slug")), template.HTMLEscapeString(i18n.Tr(r, "pages.organization_name")), template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.username")), template.HTMLEscapeString(i18n.Tr(r, "admin.nav.create_org")))
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func (h *AdminHandler) ConfigModerationOrgDisable(w http.ResponseWriter, r *http.Request) {
	h.configModerationOrgStatus(w, r, "disabled")
}
func (h *AdminHandler) ConfigModerationOrgEnable(w http.ResponseWriter, r *http.Request) {
	h.configModerationOrgStatus(w, r, "active")
}

func (h *AdminHandler) configModerationOrgStatus(w http.ResponseWriter, r *http.Request, status string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token") {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	slug := chi.URLParam(r, "slug")
	if err := h.orgService.SetModerationStatus(r.Context(), slug, status, admin.ID); err != nil {
		if errors.Is(err, service.ErrModerationOrgNotFound) {
			http.NotFound(w, r)
		} else {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		}
		return
	}
	action := "org.disabled"
	if status == "active" {
		action = "org.enabled"
	}
	h.recordAudit(r, &admin.ID, action, "organization:"+slug, "status="+status)
	http.Redirect(w, r, h.basePath()+"/moderation/orgs/"+url.PathEscape(slug), http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationOrgDelete(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "confirm", "reason") {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	slug := chi.URLParam(r, "slug")
	reason := strings.TrimSpace(r.FormValue("reason"))
	if r.FormValue("confirm") != slug || len(reason) < 10 || len(reason) > 500 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if _, err := h.orgService.SoftDeleteForModeration(r.Context(), slug); err != nil {
		if errors.Is(err, service.ErrModerationOrgNotFound) {
			http.NotFound(w, r)
		} else {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		}
		return
	}
	h.recordAudit(r, &admin.ID, "org.deleted", "organization:"+slug, "reason="+reason)
	http.Redirect(w, r, h.basePath()+"/moderation/orgs", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationOrgInvites(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	invites, err := h.inviteService.ListInviteHistoryByKind(r.Context(), service.InviteKindOrgCreation)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", "", "", i18n.Tr(r, "errors.server_error"))
		return
	}
	var rows strings.Builder
	for _, invite := range invites {
		status := i18n.Tr(r, "admin.user_list.active")
		switch {
		case invite.Revoked:
			status = i18n.Tr(r, "admin_config.ui.join_status_revoked")
		case invite.UseCount >= invite.MaxUses:
			status = i18n.Tr(r, "admin_config.ui.join_status_used")
		case !invite.ExpiresAt.After(time.Now()):
			status = i18n.Tr(r, "admin_config.ui.join_status_expired")
		}
		fmt.Fprintf(&rows, `<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td><form method="post" action="%s/moderation/orgs/invites/%d/revoke"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">%s</button></form></td></tr>`, invite.ID, template.HTMLEscapeString(invite.Label), template.HTMLEscapeString(requestTimestamp(r, invite.ExpiresAt)), status, h.basePath(), invite.ID, template.HTMLEscapeString(csrfTokenFromRequest(r)), i18n.Tr(r, "admin.org_creation_codes.revoke"))
	}
	disclosure, _, deliveryErr := h.consumeDeliveryView(w, r, "admin", admin.ID, h.basePath()+"/moderation/orgs/invites")
	if deliveryErr != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", "", "", i18n.Tr(r, "errors.server_error"))
		return
	}
	shownCode := ""
	if disclosure != "" {
		shownCode = `<section class="section-card"><h2>` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.issued")) + `</h2><p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.one_time_notice")) + `</p><div class="code-block break-anywhere"><code class="copy-value" id="creation-code-value">` + template.HTMLEscapeString(disclosure) + `</code><button class="btn copy-btn" type="button" data-js-copy aria-controls="creation-code-value" data-copied-label="` + template.HTMLEscapeString(i18n.Tr(r, "common.copied")) + `" aria-label="` + template.HTMLEscapeString(i18n.Tr(r, "common.copy_to_clipboard")) + `"><span class="copy-text" aria-live="polite">` + template.HTMLEscapeString(i18n.Tr(r, "common.copy")) + `</span></button></div></section>`
	}
	historyTitle := template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.history"))
	historyView := `<section class="section-card" aria-labelledby="creation-code-history-title"><h2 id="creation-code-history-title">` + historyTitle + `</h2><div class="empty-state" aria-labelledby="creation-code-empty-title"><svg class="empty-state-icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path fill="currentColor" d="M12 2 2 21h20L12 2zm0 5.2 6.1 11.3H5.9L12 7.2zm-1 3.3v4h2v-4h-2zm0 5v2h2v-2h-2z"/></svg><h3 class="empty-state-title" id="creation-code-empty-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.empty_title")) + `</h3><p class="empty-state-message">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.empty_message")) + `</p><a class="btn btn-secondary" href="#creation-code-form">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.issue")) + `</a></div></section>`
	if len(invites) > 0 {
		historyView = `<section class="section-card" aria-labelledby="creation-code-history-title"><h2 id="creation-code-history-title">` + historyTitle + `</h2><div class="table-wrapper"><table class="data-table"><caption class="visually-hidden">` + historyTitle + `</caption><thead><tr><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.id")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.label")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.expires")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "common.status")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.org_creation_codes.action")) + `</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div></section>`
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>%s<form id="creation-code-form" method="post" action="%s/moderation/orgs/invites"><input type="hidden" name="csrf_token" value="%s"><label for="creation-code-label">%s</label><input id="creation-code-label" name="label" maxlength="80"><label for="creation-code-expiry">%s</label><input id="creation-code-expiry" name="expires_in_days" type="number" min="1" max="30" value="7" required><button class="btn btn-primary" type="submit">%s</button></form>%s`, i18n.Tr(r, "admin.org_creation_codes.title"), shownCode, h.basePath(), template.HTMLEscapeString(csrfTokenFromRequest(r)), i18n.Tr(r, "admin.org_creation_codes.label"), i18n.Tr(r, "admin.org_creation_codes.expires_in_days"), i18n.Tr(r, "admin.org_creation_codes.issue"), historyView)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/orgs", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func (h *AdminHandler) ConfigModerationOrgInviteCreate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.cfg.Server.Orgs.NormalizedCreationMode() != "invite" {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusConflict)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "label", "expires_in_days") {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	days, err := strconv.Atoi(r.FormValue("expires_in_days"))
	if err != nil || days < 1 || days > 30 || len(label) > 80 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
		return
	}
	code, invite, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{Kind: service.InviteKindOrgCreation, Label: label, CreatedBy: admin.ID, TTL: time.Duration(days) * 24 * time.Hour})
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, &admin.ID, "org.creation_code_issued", "invite:"+strconv.FormatInt(invite.ID, 10), "organization creation code issued")
	pagePath := h.basePath() + "/moderation/orgs/invites"
	if err := h.createDeliveryView(w, r, "admin", admin.ID, pagePath, code); err != nil {
		_ = h.inviteService.RevokeInvite(r.Context(), invite.ID)
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (h *AdminHandler) ConfigModerationOrgInviteRevoke(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token") {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "invite_id"), 10, 64)
	if err != nil || id < 1 || h.inviteService.RevokeInviteByKind(r.Context(), id, service.InviteKindOrgCreation) != nil {
		http.NotFound(w, r)
		return
	}
	h.recordAudit(r, &admin.ID, "org.creation_code_revoked", "invite:"+strconv.FormatInt(id, 10), "organization creation code revoked")
	http.Redirect(w, r, h.basePath()+"/moderation/orgs/invites", http.StatusSeeOther)
}
