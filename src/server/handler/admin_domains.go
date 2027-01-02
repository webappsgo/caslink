package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

// admin domain management web pages (AI.md PART 36 — Admin Domain Management).
// These are the server-rendered, no-JS counterparts to the admin domain JSON
// API (APIAdminListDomains / APIAdminGetDomain / APIAdminSuspendDomain /
// APIAdminUnsuspendDomain / APIAdminDeleteDomain) and reuse the same
// DomainService methods, so the two surfaces never drift.

// csrfInputField renders the hidden CSRF field for no-JS admin forms, matching
// the double-submit cookie validated by CSRFMiddleware.
func csrfInputField(r *http.Request) template.HTML {
	return template.HTML(`<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfToken(r)) + `">`)
}

// domainStatusBadge renders a coloured status badge for a domain status/state.
func domainStatusBadge(lang, category, status string) template.HTML {
	status = strings.ToLower(status)
	key := "users.domains." + category + "_" + status
	label := i18n.T(lang, key)
	if label == key {
		label = i18n.T(lang, "admin.domains.unknown")
	}
	class := "badge-blue"
	switch status {
	case "active", "verified":
		class = "badge-green"
	case "suspended", "failed":
		class = "badge-red"
	case "pending", "pending_verification", "verifying":
		class = "badge-yellow"
	}
	return template.HTML(fmt.Sprintf(`<span class="badge %s">%s</span>`, class, template.HTMLEscapeString(label)))
}

// domainFlashMessage maps a ?done= query value to a human flash string.
func domainFlashMessage(lang, done string) string {
	key := ""
	switch done {
	case "suspend":
		key = "flash_suspend"
	case "unsuspend":
		key = "flash_unsuspend"
	case "delete":
		key = "flash_delete"
	case "ssl-renew":
		key = "flash_ssl_renew"
	}
	if key == "" {
		return ""
	}
	return i18n.T(lang, "admin.domains."+key)
}

func adminDomainText(r *http.Request, key string) string {
	return i18n.T(i18n.LangFromContext(r.Context()), "admin.domains."+key)
}

// ConfigDomains renders the admin list of every custom domain (GET
// /server/{admin_path}/domains).
func (h *AdminHandler) ConfigDomains(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const limit = 250
	domains, total, err := h.domainService.ListAllDomains(r.Context(), page, limit)
	if err != nil {
		h.adminLayout(w, r, adminDomainText(r, "title"), "/domains", "", "", adminDomainText(r, "load_failed"))
		return
	}

	base := h.basePath()
	var b strings.Builder
	b.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(adminDomainText(r, "title")) + `</h1>`)
	totalText := strings.ReplaceAll(adminDomainText(r, "total"), "{count}", strconv.Itoa(total))
	b.WriteString(`<div class="card"><p class="help-text">` + template.HTMLEscapeString(totalText) + `</p>`)
	if len(domains) == 0 {
		b.WriteString(`<p class="help-text">` + template.HTMLEscapeString(adminDomainText(r, "empty")) + `</p></div>`)
		h.adminLayout(w, r, adminDomainText(r, "title"), "/domains", template.HTML(b.String()), domainFlashMessage(lang, r.URL.Query().Get("done")), "")
		return
	}
	b.WriteString(`<div class="table-wrapper"><table class="data-table"><caption>` + template.HTMLEscapeString(adminDomainText(r, "title")) + `</caption><thead><tr><th scope="col">` + template.HTMLEscapeString(adminDomainText(r, "domain")) + `</th><th scope="col">` + template.HTMLEscapeString(adminDomainText(r, "owner")) + `</th><th scope="col">` + template.HTMLEscapeString(adminDomainText(r, "verification")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "users.domains.ssl")) + `</th><th scope="col">` + template.HTMLEscapeString(adminDomainText(r, "status")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "common.actions")) + `</th></tr></thead><tbody>`)
	for _, d := range domains {
		domain := jsonutil.SanitizeText(d.Domain, "url")
		detailURL := base + "/domains/" + url.PathEscape(domain)
		ownerKey := "admin.domains.owner_user"
		if d.OwnerType == "org" {
			ownerKey = "admin.domains.owner_org"
		}
		_, _ = fmt.Fprintf(&b,
			`<tr><td><a href="%s">%s</a></td><td>%s:%d</td><td>%s</td><td>%s</td><td>%s</td><td><a class="btn btn-secondary" href="%s">%s</a></td></tr>`,
			detailURL,
			template.HTMLEscapeString(domain),
			template.HTMLEscapeString(i18n.T(lang, ownerKey)), d.OwnerID,
			domainStatusBadge(lang, "verification", d.VerificationStatus),
			domainStatusBadge(lang, "ssl", d.SSLStatus),
			domainStatusBadge(lang, "state", d.Status),
			template.HTMLEscapeString(adminDomainText(r, "manage")),
			detailURL,
		)
	}
	b.WriteString(`</tbody></table></div>`)

	// Pagination controls (no-JS).
	pages := (total + limit - 1) / limit
	if pages > 1 {
		b.WriteString(`<nav class="admin-domain-pagination" aria-label="` + template.HTMLEscapeString(adminDomainText(r, "pagination")) + `">`)
		if page > 1 {
			_, _ = fmt.Fprintf(&b, `<a class="btn btn-secondary" href="%s/domains?page=%d">%s</a> `, base, page-1, template.HTMLEscapeString(adminDomainText(r, "previous")))
		}
		pageText := strings.NewReplacer("{page}", strconv.Itoa(page), "{pages}", strconv.Itoa(pages)).Replace(adminDomainText(r, "page_of"))
		b.WriteString(`<span class="help-text">` + template.HTMLEscapeString(pageText) + `</span>`)
		if page < pages {
			_, _ = fmt.Fprintf(&b, ` <a class="btn btn-secondary" href="%s/domains?page=%d">%s</a>`, base, page+1, template.HTMLEscapeString(adminDomainText(r, "next")))
		}
		b.WriteString(`</nav>`)
	}
	b.WriteString(`</div>`)

	h.adminLayout(w, r, adminDomainText(r, "title"), "/domains", template.HTML(b.String()), domainFlashMessage(lang, r.URL.Query().Get("done")), "")
}

// ConfigDomainDetail renders the view/manage page for a single domain (GET
// /server/{admin_path}/domains/{domain}).
func (h *AdminHandler) ConfigDomainDetail(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	domainName := chi.URLParam(r, "domain")
	d, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		h.adminLayout(w, r, adminDomainText(r, "title"), "/domains", "", "", adminDomainText(r, "not_found"))
		return
	}

	base := h.basePath()
	esc := template.HTMLEscapeString(d.Domain)
	pathDomain := url.PathEscape(d.Domain)
	csrf := csrfInputField(r)

	var b strings.Builder
	_, _ = fmt.Fprintf(&b, `<nav class="breadcrumb" aria-label="%s"><a href="%s/domains">%s</a> / %s</nav>`, template.HTMLEscapeString(i18n.Tr(r, "nav.breadcrumb")), base, template.HTMLEscapeString(adminDomainText(r, "title")), esc)
	_, _ = fmt.Fprintf(&b, `<h1 class="page-title">%s</h1>`, esc)

	b.WriteString(`<div class="card"><h2>` + template.HTMLEscapeString(adminDomainText(r, "details")) + `</h2>`)
	verified := i18n.T(lang, "common.no")
	if d.VerifiedAt != nil {
		verified = requestTimestamp(r, *d.VerifiedAt)
	}
	rows := [][2]string{
		{adminDomainText(r, "owner"), fmt.Sprintf("%s:%d", i18n.T(lang, "admin.domains.owner_"+d.OwnerType), d.OwnerID)},
		{adminDomainText(r, "apex"), i18n.T(lang, map[bool]string{true: "common.yes", false: "common.no"}[d.IsApex])},
		{adminDomainText(r, "wildcard"), i18n.T(lang, map[bool]string{true: "common.yes", false: "common.no"}[d.IsWildcard])},
		{adminDomainText(r, "verified_at"), verified},
		{adminDomainText(r, "check_count"), commonformat.Count(lang, int64(d.CheckCount))},
		{adminDomainText(r, "created"), requestTimestamp(r, d.CreatedAt)},
	}
	for _, row := range rows {
		_, _ = fmt.Fprintf(&b, `<div class="info-row"><span class="info-label">%s</span><span class="info-value">%s</span></div>`, template.HTMLEscapeString(row[0]), template.HTMLEscapeString(row[1]))
	}
	_, _ = fmt.Fprintf(&b, `<div class="info-row"><span class="info-label">%s</span><span class="info-value">%s</span></div>`, template.HTMLEscapeString(adminDomainText(r, "verification")), domainStatusBadge(lang, "verification", d.VerificationStatus))
	_, _ = fmt.Fprintf(&b, `<div class="info-row"><span class="info-label">%s</span><span class="info-value">%s</span></div>`, template.HTMLEscapeString(i18n.T(lang, "users.domains.ssl")), domainStatusBadge(lang, "ssl", d.SSLStatus))
	_, _ = fmt.Fprintf(&b, `<div class="info-row"><span class="info-label">%s</span><span class="info-value">%s</span></div>`, template.HTMLEscapeString(adminDomainText(r, "status")), domainStatusBadge(lang, "state", d.Status))
	b.WriteString(`</div>`)

	b.WriteString(`<div class="card"><h2>` + template.HTMLEscapeString(adminDomainText(r, "actions")) + `</h2>`)
	actionPath := func(action string) string {
		return base + "/domains/" + pathDomain + "/" + action
	}
	if strings.EqualFold(d.Status, "suspended") {
		_, _ = fmt.Fprintf(&b, `<form method="post" action="%s">%s<button class="btn btn-primary" type="submit">%s</button></form> `, template.HTMLEscapeString(actionPath("unsuspend")), csrf, template.HTMLEscapeString(adminDomainText(r, "unsuspend")))
	} else {
		_, _ = fmt.Fprintf(&b, `<form method="post" action="%s">%s<button class="btn btn-secondary" type="submit">%s</button></form> `, template.HTMLEscapeString(actionPath("suspend")), csrf, template.HTMLEscapeString(adminDomainText(r, "suspend")))
	}
	_, _ = fmt.Fprintf(&b, `<form method="post" action="%s">%s<p>%s</p><label>%s <input name="confirm" required autocomplete="off"></label><button class="btn btn-danger" type="submit">%s</button></form>`, template.HTMLEscapeString(actionPath("delete")), csrf, template.HTMLEscapeString(adminDomainText(r, "force_delete_confirm")), template.HTMLEscapeString(adminDomainText(r, "domain")), template.HTMLEscapeString(adminDomainText(r, "force_delete")))
	_, _ = fmt.Fprintf(&b,
		`<form method="POST" action="%s">%s<button type="submit" class="btn btn-secondary">%s</button></form>`,
		template.HTMLEscapeString(actionPath("ssl/renew")), csrf, template.HTMLEscapeString(adminDomainText(r, "force_ssl_renewal")))
	b.WriteString(`</div>`)

	h.adminLayout(w, r, adminDomainText(r, "title"), "/domains", template.HTML(b.String()), domainFlashMessage(lang, r.URL.Query().Get("done")), "")
}

// ConfigDomainSuspend suspends a domain then redirects back to its detail page
// (POST /server/{admin_path}/domains/{domain}/suspend).
func (h *AdminHandler) ConfigDomainSuspend(w http.ResponseWriter, r *http.Request) {
	h.domainWebAction(w, r, "suspend")
}

// ConfigDomainUnsuspend unsuspends a domain (POST .../{domain}/unsuspend).
func (h *AdminHandler) ConfigDomainUnsuspend(w http.ResponseWriter, r *http.Request) {
	h.domainWebAction(w, r, "unsuspend")
}

// ConfigDomainDelete force-deletes a domain then redirects to the list
// (POST .../{domain}/delete).
func (h *AdminHandler) ConfigDomainDelete(w http.ResponseWriter, r *http.Request) {
	h.domainWebAction(w, r, "delete")
}

// ConfigDomainSSLRenew forces a DNS-01 certificate renewal for any owned domain.
func (h *AdminHandler) ConfigDomainSSLRenew(w http.ResponseWriter, r *http.Request) {
	h.domainWebAction(w, r, "ssl-renew")
}

// domainWebAction is the shared body for the three mutating domain web actions.
func (h *AdminHandler) domainWebAction(w http.ResponseWriter, r *http.Request, action string) {
	title := adminDomainText(r, "title")
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	domainName := chi.URLParam(r, "domain")
	d, err := h.domainService.GetDomainByName(r.Context(), domainName)
	if err != nil {
		h.adminLayout(w, r, title, "/domains", "", "", adminDomainText(r, "not_found"))
		return
	}
	if action == "delete" {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil || r.Form.Get("confirm") != d.Domain || len(r.PostForm["confirm"]) != 1 {
			h.adminLayout(w, r, title, "/domains", "", "", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
	}

	base := h.basePath()
	detailURL := base + "/domains/" + url.PathEscape(d.Domain)
	actorID := &admin.ID

	switch action {
	case "suspend":
		if err := h.domainService.SuspendDomain(r.Context(), d.ID, actorID); err != nil {
			h.adminLayout(w, r, title, "/domains", "", "", adminDomainText(r, "suspend_failed"))
			return
		}
		h.recordAudit(r, actorID, "domain.suspend", "domain:"+d.Domain, "suspended "+d.Domain)
		http.Redirect(w, r, detailURL+"?done=suspend", http.StatusSeeOther)
	case "unsuspend":
		if err := h.domainService.UnsuspendDomain(r.Context(), d.ID, actorID); err != nil {
			h.adminLayout(w, r, title, "/domains", "", "", adminDomainText(r, "unsuspend_failed"))
			return
		}
		h.recordAudit(r, actorID, "domain.unsuspend", "domain:"+d.Domain, "unsuspended "+d.Domain)
		http.Redirect(w, r, detailURL+"?done=unsuspend", http.StatusSeeOther)
	case "delete":
		if err := h.domainService.AdminDeleteDomain(r.Context(), d.ID, actorID); err != nil {
			h.adminLayout(w, r, title, "/domains", "", "", adminDomainText(r, "delete_failed"))
			return
		}
		h.recordAudit(r, actorID, "domain.force_delete", "domain:"+d.Domain, fmt.Sprintf("force-deleted %s (owner %s:%d)", d.Domain, d.OwnerType, d.OwnerID))
		http.Redirect(w, r, base+"/domains?done=delete", http.StatusSeeOther)
	case "ssl-renew":
		if _, err := h.domainService.IssueDNS01Cert(r.Context(), d.OwnerType, d.OwnerID, d.Domain); err != nil {
			h.adminLayout(w, r, title, "/domains", "", "", adminDomainText(r, "ssl_renew_failed"))
			return
		}
		h.recordAudit(r, actorID, "domain.ssl_renew", "domain:"+d.Domain, "forced SSL renewal for "+d.Domain)
		http.Redirect(w, r, detailURL+"?done=ssl-renew", http.StatusSeeOther)
	}
}
