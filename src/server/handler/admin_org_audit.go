package handler

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

// AdminOrgAudit shows an organization audit stream to an authenticated server admin.
func (h *AdminHandler) AdminOrgAudit(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	slug := chi.URLParam(r, "slug")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var orgID int64
	if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT id FROM organizations WHERE slug = ?`, slug).Scan(&orgID); err != nil {
		http.NotFound(w, r)
		return
	}
	if err := h.auditService.RecordEvent(ctx, &admin.ID, "admin", "admin.org_audit_viewed", "org:"+slug, "", realClientIP(r), r.UserAgent()); err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.record_failed"), http.StatusInternalServerError)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	filter, valid := parseOrgAuditFilter(r)
	if !valid {
		http.Error(w, i18n.Tr(r, "admin_org_audit.invalid_filter"), http.StatusBadRequest)
		return
	}
	entries, total, err := h.orgAuditService.ListFiltered(ctx, orgID, page, 50, filter)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_org_audit.load_failed"), http.StatusInternalServerError)
		return
	}
	var body strings.Builder
	safe := func(value, field string) string {
		return template.HTMLEscapeString(jsonutil.SanitizeText(value, field))
	}
	body.WriteString(`<h1 class="page-title">` + i18n.Tr(r, "admin_org_audit.title") + `: ` + safe(slug, "target") + `</h1><form method="get"><label for="from">` + i18n.Tr(r, "admin_org_audit.from") + `</label><input id="from" type="date" name="from" value="` + safe(r.FormValue("from"), "") + `"><label for="to">` + i18n.Tr(r, "admin_org_audit.to") + `</label><input id="to" type="date" name="to" value="` + safe(r.FormValue("to"), "") + `"><label for="event_type">` + i18n.Tr(r, "admin_org_audit.event_type") + `</label><input id="event_type" name="event_type" value="` + safe(filter.Action, "") + `"><label for="actor">` + i18n.Tr(r, "admin_org_audit.actor_id") + `</label><input id="actor" name="actor" value="` + safe(r.FormValue("actor"), "") + `"><label for="target">` + i18n.Tr(r, "admin_org_audit.target") + `</label><input id="target" name="target" value="` + safe(filter.Target, "target") + `"><label for="search">` + i18n.Tr(r, "admin_org_audit.search") + `</label><input id="search" name="search" value="` + safe(filter.Search, "message") + `"><button type="submit">` + i18n.Tr(r, "admin_org_audit.filter") + `</button></form>`)
	if len(entries) == 0 {
		body.WriteString(`<p>` + i18n.Tr(r, "admin_org_audit.empty") + `</p>`)
	} else {
		body.WriteString(`<div class="table-wrap"><table><thead><tr><th>` + i18n.Tr(r, "admin_org_audit.time") + `</th><th>` + i18n.Tr(r, "admin_org_audit.event") + `</th><th>` + i18n.Tr(r, "admin_org_audit.actor") + `</th><th>` + i18n.Tr(r, "admin_org_audit.target") + `</th><th>` + i18n.Tr(r, "admin_org_audit.details") + `</th></tr></thead><tbody>`)
		for _, event := range entries {
			actor := "—"
			if event.ActorID != nil {
				actor = strconv.FormatInt(*event.ActorID, 10)
			}
			fmt.Fprintf(&body, `<tr><td><time datetime="%s">%s</time></td><td><code>%s</code></td><td>%s</td><td class="break-all">%s</td><td class="break-all">%s</td></tr>`, event.CreatedAt.UTC().Format(time.RFC3339), requestTimestamp(r, event.CreatedAt), safe(event.Action, ""), safe(actor, ""), safe(event.Target, "target"), safe(event.Details, "message"))
		}
		body.WriteString(`</tbody></table></div>`)
	}
	fmt.Fprintf(&body, `<p>%s</p>`, i18n.Trf(r, "admin_org_audit.count", strconv.Itoa(total)))
	h.adminLayout(w, r, i18n.Tr(r, "admin_org_audit.page_title"), "/orgs", template.HTML(body.String()), "", "")
}
