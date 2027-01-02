package handler

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

type ipBlockView struct {
	service.IPBlock
	BlockedAtText, ExpiresAtText, ReleasedAtText, CountdownText string
}

// IPBlockBulkResponse reports the blocked addresses released by one bulk operation.
type IPBlockBulkResponse struct {
	Unblocked int      `json:"unblocked"`
	NotFound  []string `json:"not_found"`
}

func (h *AdminHandler) ConfigBlockedIPs(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	blocks, err := h.authService.ListIPBlocks(r.Context())
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.load_failed"), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	views := make([]ipBlockView, 0, len(blocks))
	for _, b := range blocks {
		v := ipBlockView{IPBlock: b, BlockedAtText: formatIPBlockTime(r, b.BlockedAt)}
		if b.ExpiresAt != nil {
			v.ExpiresAtText = formatIPBlockTime(r, *b.ExpiresAt)
			if b.ReleasedAt == nil && b.ExpiresAt.After(now) {
				v.CountdownText = commonformat.Duration(i18n.LangFromContext(r.Context()), b.ExpiresAt.Sub(now))
			}
		} else {
			v.ExpiresAtText = i18n.Tr(r, "admin_config.ui.never")
		}
		if b.ReleasedAt != nil {
			v.ReleasedAtText = formatIPBlockTime(r, *b.ReleasedAt)
		}
		views = append(views, v)
	}
	title := i18n.Tr(r, "admin.ip_blocks.title")
	ipLabel := template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.ip"))
	cidrLabel := template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.cidr"))
	reasonLabel := template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.reason"))
	activeRows := strings.Builder{}
	historyRows := strings.Builder{}
	for _, b := range views {
		address := b.IP
		if address == "" {
			address = b.CIDR
		}
		active := b.ReleasedAt == nil && (b.ExpiresAt == nil || b.ExpiresAt.After(now))
		statusKey := "admin.ip_blocks.status_expired"
		if active {
			statusKey = "admin.ip_blocks.status_active"
		} else if b.ReleasedAt != nil {
			statusKey = "admin.ip_blocks.status_released"
		}
		action := ""
		detailAddress := strings.ReplaceAll(address, "/", "_")
		detailPath := h.basePath() + "/security/blocked-ips/" + url.PathEscape(detailAddress)
		addressLink := `<a href="` + template.HTMLEscapeString(detailPath) + `">` + template.HTMLEscapeString(address) + `</a>`
		if active {
			actionPath := detailPath + "/delete"
			action = fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger">%s</button></form>`, template.HTMLEscapeString(actionPath), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.unblock")))
		}
		releasedAt := b.ReleasedAtText
		if releasedAt == "" {
			releasedAt = i18n.Tr(r, "admin_config.ui.never")
		}
		check := ""
		if active {
			check = `<input type="checkbox" form="bulkIPBlocks" name="ip" value="` + template.HTMLEscapeString(address) + `" aria-label="` + template.HTMLEscapeString(address) + `">`
		}
		expiresAtText := b.ExpiresAtText
		if b.CountdownText != "" {
			expiresAtText += " (" + i18n.Trf(r, "admin.ip_blocks.expires_in", "duration", b.CountdownText) + ")"
		}
		offenseCount := commonformat.Count(i18n.LangFromContext(r.Context()), int64(b.OffenseCount))
		row := fmt.Sprintf(`<tr><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`, check, addressLink, template.HTMLEscapeString(ipBlockTypeLabel(r, b.Type)), template.HTMLEscapeString(ipBlockReasonLabel(r, b.Reason)), template.HTMLEscapeString(i18n.Tr(r, statusKey)), template.HTMLEscapeString(b.BlockedAtText), template.HTMLEscapeString(expiresAtText), template.HTMLEscapeString(releasedAt), template.HTMLEscapeString(offenseCount), action)
		if active {
			activeRows.WriteString(row)
		} else {
			historyRows.WriteString(row)
		}
	}
	content := `<h1 class="page-title">` + template.HTMLEscapeString(title) + `</h1><form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/blocked-ips") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><label>` + ipLabel + ` <input name="ip" required></label><label>` + reasonLabel + ` <input name="reason" maxlength="500" placeholder="` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.manual")) + `"></label><label>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.extend_duration")) + ` <input name="duration" pattern="[0-9]+[mhd]"></label><button class="btn btn-primary">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.block")) + `</button></form>`
	content += `<form id="bulkIPBlocks" method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/blocked-ips/bulk") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><input type="hidden" name="action" value="unblock"><button class="btn btn-danger">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.bulk_unblock")) + `</button></form><p><a href="` + template.HTMLEscapeString(h.basePath()+"/security/blocked-ips/export?format=csv") + `">CSV</a> · <a href="` + template.HTMLEscapeString(h.basePath()+"/security/blocked-ips/export?format=json") + `">JSON</a></p>`
	content += ipBlockTable(r, i18n.Tr(r, "admin.ip_blocks.active_blocks"), ipLabel, cidrLabel, reasonLabel, activeRows.String(), true)
	content += ipBlockTable(r, i18n.Tr(r, "admin.ip_blocks.block_history"), ipLabel, cidrLabel, reasonLabel, historyRows.String(), false)
	h.adminLayout(w, r, title, "/security/blocked-ips", template.HTML(content), "", "")
}

func ipBlockTable(r *http.Request, title, ipLabel, cidrLabel, reasonLabel, rows string, active bool) string {
	empty := "admin.ip_blocks.no_active_blocks"
	if !active {
		empty = "admin.ip_blocks.no_history"
	}
	if rows == "" {
		return `<section><h2>` + template.HTMLEscapeString(title) + `</h2><p>` + template.HTMLEscapeString(i18n.Tr(r, empty)) + `</p></section>`
	}
	return `<section><h2>` + template.HTMLEscapeString(title) + `</h2><div class="table-wrapper"><table><thead><tr><th scope="col">` + ipLabel + ` / ` + cidrLabel + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.type")) + `</th><th scope="col">` + reasonLabel + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.status")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.blocked_at")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.expires_at")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.released_at")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.offenses")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.actions")) + `</th></tr></thead><tbody>` + rows + `</tbody></table></div></section>`
}

func ipBlockTypeLabel(r *http.Request, value string) string {
	key := map[string]string{
		"temporary": "admin.ip_blocks.type_temporary",
		"extended":  "admin.ip_blocks.type_extended",
		"permanent": "admin.ip_blocks.type_permanent",
	}[value]
	if key == "" {
		return value
	}
	return i18n.Tr(r, key)
}

func ipBlockReasonLabel(r *http.Request, value string) string {
	key := map[string]string{
		"manual":      "admin.ip_blocks.reason_manual",
		"brute_force": "admin.ip_blocks.reason_brute_force",
	}[value]
	if key == "" {
		return value
	}
	return i18n.Tr(r, key)
}

func (h *AdminHandler) APIListBlockedIPs(w http.ResponseWriter, r *http.Request) {
	if adminActorID(r) == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	blocks, err := h.authService.ListIPBlocks(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.ip_blocks.load_failed"))
		return
	}
	respondJSON(w, http.StatusOK, blocks)
}

func (h *AdminHandler) BlockIPAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if r.ParseForm() != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusBadRequest)
		return
	}
	input := ipBlockInput{IP: strings.TrimSpace(r.FormValue("ip")), Reason: strings.TrimSpace(r.FormValue("reason"))}
	input.Duration = strings.TrimSpace(r.FormValue("duration"))
	if input.Reason == "" {
		input.Reason = "manual"
	}
	if err := h.authService.BlockIPForDuration(r.Context(), input.IP, "", input.Reason, input.Duration, admin.ID, realClientIP(r), r.UserAgent()); err != nil {
		if errors.Is(err, service.ErrIPBlockAlreadyActive) {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
			return
		}
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.invalid_address"), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/blocked-ips", http.StatusSeeOther)
}

type ipBlockInput struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"`
}

func (h *AdminHandler) APIBlockIPAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	adminID := int64(0)
	if id := adminActorID(r); id != nil {
		adminID = *id
	}
	if adminID == 0 {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var input ipBlockInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	if input.Reason == "" {
		input.Reason = "manual"
	}
	if len(input.Reason) > 500 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.ip_blocks.invalid_address"))
		return
	}
	if err := h.authService.BlockIPForDuration(r.Context(), input.IP, "", input.Reason, input.Duration, adminID, realClientIP(r), r.UserAgent()); err != nil {
		if errors.Is(err, service.ErrIPBlockAlreadyActive) {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.ip_blocks.invalid_address"))
		return
	}
	block, err := h.authService.GetIPBlock(r.Context(), input.IP)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.ip_blocks.load_failed"))
		return
	}
	respondJSON(w, http.StatusCreated, block)
}

func (h *AdminHandler) IPBlockDetail(w http.ResponseWriter, r *http.Request) {
	address, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_address"))
		return
	}
	address = strings.ReplaceAll(address, "_", "/")
	block, err := h.authService.GetIPBlock(r.Context(), address)
	if err != nil {
		if err == sql.ErrNoRows {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "admin.ip_blocks.not_found"))
		} else {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.ip_blocks.load_failed"))
		}
		return
	}
	respondJSON(w, http.StatusOK, block)
}

func (h *AdminHandler) IPBlockDetailPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	address, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	address = strings.ReplaceAll(address, "_", "/")
	block, err := h.authService.GetIPBlock(r.Context(), address)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
		} else {
			http.Error(w, i18n.Tr(r, "admin.ip_blocks.load_failed"), http.StatusInternalServerError)
		}
		return
	}
	events, err := service.NewAuditService(h.store).ListIPBlockEvents(r.Context(), address, 50)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.load_failed"), http.StatusInternalServerError)
		return
	}
	base := h.basePath() + "/security/blocked-ips/" + url.PathEscape(strings.ReplaceAll(address, "/", "_"))
	expires := i18n.Tr(r, "admin_config.ui.never")
	if block.ExpiresAt != nil {
		expires = formatIPBlockTime(r, *block.ExpiresAt)
	}
	var body strings.Builder
	sanitize := func(value, field string) string {
		return template.HTMLEscapeString(jsonutil.SanitizeText(value, field))
	}
	body.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.detail_title")) + `</h1><dl>`)
	for _, item := range [][2]string{{i18n.Tr(r, "admin.ip_blocks.ip"), address}, {i18n.Tr(r, "admin.ip_blocks.type"), ipBlockTypeLabel(r, block.Type)}, {i18n.Tr(r, "admin.ip_blocks.reason"), ipBlockReasonLabel(r, block.Reason)}, {i18n.Tr(r, "admin.ip_blocks.blocked_at"), formatIPBlockTime(r, block.BlockedAt)}, {i18n.Tr(r, "admin.ip_blocks.expires_at"), expires}, {i18n.Tr(r, "admin.ip_blocks.offenses"), fmt.Sprint(block.OffenseCount)}} {
		body.WriteString(`<dt>` + template.HTMLEscapeString(item[0]) + `</dt><dd>` + sanitize(item[1], "") + `</dd>`)
	}
	body.WriteString(`</dl><h2>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.related_events")) + `</h2><p><a href="` + template.HTMLEscapeString(h.basePath()+"/logs/audit?q="+url.QueryEscape(address)) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.audit_log")) + `</a></p>`)
	if len(events) == 0 {
		body.WriteString(`<p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.no_events")) + `</p>`)
	} else {
		body.WriteString(`<ul>`)
		for _, event := range events {
			details := strings.ReplaceAll(event.Details, `\u0026`, "&")
			body.WriteString(`<li><time datetime="` + template.HTMLEscapeString(event.CreatedAt.Format(time.RFC3339)) + `">` + template.HTMLEscapeString(formatIPBlockTime(r, event.CreatedAt)) + `</time> — ` + sanitize(event.Action, "") + ` — ` + sanitize(details, "message") + `</li>`)
		}
		body.WriteString(`</ul>`)
	}
	if block.ReleasedAt == nil {
		csrf := template.HTMLEscapeString(csrfTokenFromRequest(r))
		body.WriteString(`<form method="post" action="` + template.HTMLEscapeString(base+"/delete") + `"><input type="hidden" name="csrf_token" value="` + csrf + `"><button class="btn btn-danger">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.unblock")) + `</button></form>`)
		body.WriteString(`<form method="post" action="` + template.HTMLEscapeString(base+"/extend") + `"><input type="hidden" name="csrf_token" value="` + csrf + `"><label>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.extend_duration")) + ` <input name="duration" required pattern="[0-9]+[mhd]"></label><button class="btn">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.extend")) + `</button></form>`)
		body.WriteString(`<form method="post" action="` + template.HTMLEscapeString(base+"/permanent") + `"><input type="hidden" name="csrf_token" value="` + csrf + `"><button class="btn btn-danger">` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.make_permanent")) + `</button></form>`)
	}
	title := i18n.Tr(r, "admin.ip_blocks.detail_title")
	h.adminLayout(w, r, title, "/security/blocked-ips", template.HTML(body.String()), "", "")
}

func (h *AdminHandler) IPBlockExtendPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusBadRequest)
		return
	}
	address := strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/")
	if _, err := h.authService.ExtendIPBlock(r.Context(), address, r.FormValue("duration"), admin.ID, realClientIP(r), r.UserAgent()); err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.invalid_duration"), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/blocked-ips/"+url.PathEscape(strings.ReplaceAll(address, "/", "_")), http.StatusSeeOther)
}

func (h *AdminHandler) IPBlockPermanentPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	address := strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/")
	if _, err := h.authService.MakeIPBlockPermanent(r.Context(), address, admin.ID, realClientIP(r), r.UserAgent()); err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.not_found"), http.StatusNotFound)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/blocked-ips/"+url.PathEscape(strings.ReplaceAll(address, "/", "_")), http.StatusSeeOther)
}

func (h *AdminHandler) IPBlockBulkPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusBadRequest)
		return
	}
	addresses := r.Form["ip"]
	if r.FormValue("action") != "unblock" || len(addresses) < 1 || len(addresses) > 500 {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	if _, _, err := h.authService.UnblockIPAddresses(r.Context(), addresses, admin.ID, realClientIP(r), r.UserAgent()); err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.load_failed"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/blocked-ips", http.StatusSeeOther)
}

func (h *AdminHandler) APIIPBlockUpdate(w http.ResponseWriter, r *http.Request) {
	adminID := adminActorID(r)
	if adminID == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var input map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(&input); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	address, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_address"))
		return
	}
	var block service.IPBlock
	switch {
	case len(input) == 1 && input["extend"] != nil:
		var duration string
		if err = json.Unmarshal(input["extend"], &duration); err == nil {
			block, err = h.authService.ExtendIPBlock(r.Context(), address, duration, *adminID, realClientIP(r), r.UserAgent())
		}
	case len(input) == 1 && input["permanent"] != nil:
		var permanent bool
		if err = json.Unmarshal(input["permanent"], &permanent); err == nil && permanent {
			block, err = h.authService.MakeIPBlockPermanent(r.Context(), address, *adminID, realClientIP(r), r.UserAgent())
		} else if err == nil {
			err = fmt.Errorf("permanent must be true")
		}
	default:
		err = fmt.Errorf("exactly one supported update is required")
	}
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, sql.ErrNoRows) {
			status = http.StatusNotFound
		}
		respondError(w, status, i18n.Tr(r, "admin.ip_blocks.invalid_duration"))
		return
	}
	respondJSON(w, http.StatusOK, block)
}

func (h *AdminHandler) APIIPBlockBulk(w http.ResponseWriter, r *http.Request) {
	adminID := adminActorID(r)
	if adminID == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var input struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	if input.Action != "unblock" || len(input.IPs) < 1 || len(input.IPs) > 500 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.ip_blocks.invalid_request"))
		return
	}
	unblocked, notFound, err := h.authService.UnblockIPAddresses(r.Context(), input.IPs, *adminID, realClientIP(r), r.UserAgent())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.ip_blocks.load_failed"))
		return
	}
	respondJSON(w, http.StatusOK, IPBlockBulkResponse{Unblocked: unblocked, NotFound: notFound})
}

func (h *AdminHandler) IPBlockExport(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	h.writeIPBlockExport(w, r)
}

func (h *AdminHandler) APIIPBlockExport(w http.ResponseWriter, r *http.Request) {
	if adminActorID(r) == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	h.writeIPBlockExport(w, r)
}

func (h *AdminHandler) writeIPBlockExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.invalid_request"), http.StatusBadRequest)
		return
	}
	blocks, err := h.authService.ListIPBlocks(r.Context())
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.load_failed"), http.StatusInternalServerError)
		return
	}
	filename := "blocked-ips." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = jsonutil.Write(w, blocks)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
	for _, block := range blocks {
		expires := ""
		if block.ExpiresAt != nil {
			expires = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		_ = writer.Write([]string{block.IP, block.CIDR, block.Type, block.Reason, block.BlockedAt.UTC().Format(time.RFC3339), expires, fmt.Sprint(block.OffenseCount), fmt.Sprint(block.AutoBlocked), block.BlockedBy})
	}
	writer.Flush()
}

func (h *AdminHandler) IPBlockRemove(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	address, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.not_found"), http.StatusNotFound)
		return
	}
	address = strings.ReplaceAll(address, "_", "/")
	if err := h.authService.UnblockIPByAddress(r.Context(), address, admin.ID, realClientIP(r), r.UserAgent()); err != nil {
		http.Error(w, i18n.Tr(r, "admin.ip_blocks.not_found"), http.StatusNotFound)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/blocked-ips", http.StatusSeeOther)
}

func (h *AdminHandler) APIIPBlockRemove(w http.ResponseWriter, r *http.Request) {
	adminID := int64(0)
	if id := adminActorID(r); id != nil {
		adminID = *id
	}
	if adminID == 0 {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	address, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.ip_blocks.invalid_address"))
		return
	}
	address = strings.ReplaceAll(address, "_", "/")
	if err := h.authService.UnblockIPByAddress(r.Context(), address, adminID, realClientIP(r), r.UserAgent()); err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "admin.ip_blocks.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"unblocked": true})
}

func (h *AdminHandler) IPBlockPurgeExpired(w http.ResponseWriter, r *http.Request) {
	count, err := h.authService.PurgeExpiredIPBlocks(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.ip_blocks.purge_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]int64{"purged": count})
}

func formatIPBlockTime(r *http.Request, t time.Time) string {
	return requestTimestamp(r, t)
}
