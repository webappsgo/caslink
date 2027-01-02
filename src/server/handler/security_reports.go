package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
)

var cveIdentifierPattern = regexp.MustCompile(`^CVE-[0-9]{4}-N[0-9]{4,}$`)

// AdminSecurityReports lists security reports for authenticated server admins.
func (h *AdminHandler) AdminSecurityReports(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	t := func(key string) string { return i18n.T(lang, "admin.security_reports."+key) }
	if h.getAdminFromSession(r) == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	reports, err := h.store.ListSecurityReports(r.URL.Query().Get("status"))
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	var b strings.Builder
	b.WriteString(`<h1>` + template.HTMLEscapeString(t("page_title")) + `</h1><form method="get"><label for="status">` + template.HTMLEscapeString(t("status_filter")) + `</label><select id="status" name="status"><option value=""`)
	if r.URL.Query().Get("status") == "" {
		b.WriteString(` selected`)
	}
	b.WriteString(`>` + template.HTMLEscapeString(t("all_statuses")) + `</option>`)
	for _, status := range []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"} {
		selected := ""
		if r.URL.Query().Get("status") == status {
			selected = " selected"
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, status, selected, template.HTMLEscapeString(t("statuses."+status)))
	}
	b.WriteString(`</select><button type="submit">` + template.HTMLEscapeString(t("filter")) + `</button></form>`)
	var rows strings.Builder
	rowCount := 0
	for _, report := range reports {
		plain, err := h.decryptSecurityReportWithContext(r.Context(), securityReportFromDetail(report))
		if err != nil {
			log.Printf("security.report_decrypt_failed tracking_id=%s", report.TrackingID)
			continue
		}
		var body map[string]any
		if json.Unmarshal(plain, &body) != nil {
			continue
		}
		summary, _ := body["summary"].(string)
		rows.WriteString(`<tr><td><a href="` + template.HTMLEscapeString("/server/"+h.adminPath+"/security/reports/"+report.TrackingID) + `">` + template.HTMLEscapeString(report.TrackingID) + `</a></td><td>` + template.HTMLEscapeString(jsonutil.SanitizeText(summary, "message")) + `</td><td>` + template.HTMLEscapeString(t("severities."+report.Severity)) + `</td><td>` + template.HTMLEscapeString(t("statuses."+report.Status)) + `</td></tr>`)
		rowCount++
	}
	if rowCount == 0 {
		clearFilter := template.HTMLEscapeString("/server/" + h.adminPath + "/security/reports")
		b.WriteString(`<section class="empty-state" aria-labelledby="security-reports-empty-title"><svg class="empty-state-icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path fill="currentColor" d="M12 2 2 21h20L12 2zm0 5.2 6.1 11.3H5.9L12 7.2zm-1 3.3v4h2v-4h-2zm0 5v2h2v-2h-2z"/></svg><h2 class="empty-state-title" id="security-reports-empty-title">` + template.HTMLEscapeString(t("empty_title")) + `</h2><p class="empty-state-message">` + template.HTMLEscapeString(t("empty_message")) + `</p><a class="btn btn-secondary" href="` + clearFilter + `">` + template.HTMLEscapeString(t("clear_filter")) + `</a></section>`)
	} else {
		b.WriteString(`<div class="table-wrapper"><table class="data-table"><caption>` + template.HTMLEscapeString(t("page_title")) + `</caption><thead><tr><th scope="col">` + template.HTMLEscapeString(t("tracking_id")) + `</th><th scope="col">` + template.HTMLEscapeString(t("summary")) + `</th><th scope="col">` + template.HTMLEscapeString(t("severity")) + `</th><th scope="col">` + template.HTMLEscapeString(t("status")) + `</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div>`)
	}
	h.adminLayout(w, r, t("page_title"), "security/reports", template.HTML(b.String()), "", "")
}

// AdminSecurityReport shows decrypted report data only to an authenticated admin.
func (h *AdminHandler) AdminSecurityReport(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	t := func(key string) string { return i18n.T(lang, "admin.security_reports."+key) }
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	id := chi.URLParam(r, "tracking_id")
	report, err := h.store.GetSecurityReport(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	plain, err := h.decryptSecurityReportWithContext(r.Context(), securityReportFromDetail(report))
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	var body map[string]any
	if err = json.Unmarshal(plain, &body); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !routecontract.IsHeadRequest(r.Context()) {
		if err := h.auditService.RecordEvent(r.Context(), &admin.ID, "admin", "security.report_viewed", "security_report:"+id, "", r.RemoteAddr, r.UserAgent()); err != nil {
			log.Printf("security.report_view_audit_failed tracking_id=%s", id)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<nav class="breadcrumb" aria-label="%s"><a href="/server/%s/security/reports">%s</a></nav><h1 class="page-title">%s: %s</h1><dl>`, template.HTMLEscapeString(i18n.Tr(r, "nav.breadcrumb")), template.HTMLEscapeString(h.adminPath), template.HTMLEscapeString(t("page_title")), template.HTMLEscapeString(t("detail_title")), template.HTMLEscapeString(id))
	for _, field := range []string{"summary", "component", "endpoint", "severity", "steps", "impact", "suggested_fix", "researcher_gpg", "cve_requested", "disclosure_timeline"} {
		value := fmt.Sprint(body[field])
		if value != "<nil>" {
			label := t(field)
			if field == "severity" {
				value = t("severities." + value)
			}
			fieldType := ""
			if field == "endpoint" {
				fieldType = "url"
			}
			if field == "summary" || field == "steps" || field == "impact" || field == "suggested_fix" {
				fieldType = "message"
			}
			value = jsonutil.SanitizeText(value, fieldType)
			fmt.Fprintf(&b, `<dt>%s</dt><dd>%s</dd>`, template.HTMLEscapeString(label), template.HTMLEscapeString(value))
		}
	}
	researcherHasKey := false
	if report.ContactEncrypted != "" {
		if contactBytes, decErr := h.decryptSecurityReportValue(r.Context(), report.TrackingID, "contact_enc", report.ContactEncrypted); decErr == nil {
			var contact struct {
				ResearcherGPG string `json:"researcher_gpg"`
			}
			if json.Unmarshal(contactBytes, &contact) == nil {
				researcherHasKey = strings.TrimSpace(contact.ResearcherGPG) != ""
			}
		}
	}
	fmt.Fprintf(&b, `</dl><form method="post" action="/server/%s/security/reports/%s"><input type="hidden" name="csrf_token" value="%s"><label for="status">%s</label><select id="status" name="status">`, template.HTMLEscapeString(h.adminPath), template.HTMLEscapeString(id), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(t("status")))
	for _, status := range []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"} {
		selected := ""
		if status == report.Status {
			selected = " selected"
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, status, selected, template.HTMLEscapeString(t("statuses."+status)))
	}
	fmt.Fprintf(&b, `</select><label for="severity_update">%s</label><select id="severity_update" name="severity">`, template.HTMLEscapeString(t("severity")))
	for _, severity := range []string{"critical", "high", "medium", "low", "informational"} {
		selected := ""
		if severity == report.Severity {
			selected = " selected"
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, severity, selected, template.HTMLEscapeString(t("severities."+severity)))
	}
	fmt.Fprintf(&b, `</select><label for="researcher_comment">%s</label><textarea id="researcher_comment" name="researcher_comment" maxlength="2000">%s</textarea><label for="disclosure_date">%s</label><input id="disclosure_date" name="disclosure_date" type="date" value="%s"><label for="cve_id">%s</label><input id="cve_id" name="cve_id" maxlength="32" value="%s">`, template.HTMLEscapeString(t("researcher_comment")), template.HTMLEscapeString(jsonutil.SanitizeText(report.Comment, "message")), template.HTMLEscapeString(t("expected_disclosure_date")), template.HTMLEscapeString(report.DisclosureDate), template.HTMLEscapeString(t("cve_identifier")), template.HTMLEscapeString(report.CVEID))
	if researcherHasKey {
		b.WriteString(`<label for="researcher_update">` + template.HTMLEscapeString(t("researcher_update")) + `</label><textarea id="researcher_update" name="researcher_update" maxlength="5000"></textarea>`)
	}
	b.WriteString(`<button type="submit">` + template.HTMLEscapeString(t("save_update")) + `</button></form>`)
	h.adminLayout(w, r, t("detail_title"), "security/reports", template.HTML(b.String()), "", "")
}

func (h *AdminHandler) decryptSecurityReport(report store.SecurityReport) ([]byte, error) {
	return h.decryptSecurityReportWithContext(context.Background(), report)
}

func (h *AdminHandler) decryptSecurityReportWithContext(ctx context.Context, report store.SecurityReport) ([]byte, error) {
	if report.BodyAlgorithm == "pgp" {
		if h.pgpManager == nil {
			return nil, fmt.Errorf("PGP report decryption is unavailable")
		}
		return h.pgpManager.DecryptReport(report.BodyEncrypted)
	}
	return h.decryptSecurityReportValue(ctx, report.TrackingID, "body_enc", report.BodyEncrypted)
}

func (h *AdminHandler) decryptSecurityReportValue(ctx context.Context, trackingID, column, stored string) ([]byte, error) {
	if column != "body_enc" && column != "contact_enc" {
		return nil, fmt.Errorf("unsupported security report encrypted column")
	}
	current, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return nil, err
	}
	plain, currentErr := appcrypto.DecryptGCM(current, stored)
	if currentErr == nil {
		return plain, nil
	}
	logFailure := func() {
		log.Printf("WARN security.decrypt_failed table=security_reports row_id=%s", trackingID)
	}
	var wrapped, expires string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err = h.store.ServerDB.QueryRowContext(queryCtx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='encryption_key_previous_until' WHERE p.name='encryption_key_previous'`).Scan(&wrapped, &expires)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		logFailure()
		return nil, currentErr
	}
	if err != nil {
		logFailure()
		return nil, err
	}
	until, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().UTC().Before(until) || !strings.HasPrefix(wrapped, "enc:v1:") {
		logFailure()
		return nil, currentErr
	}
	previous, err := appcrypto.DecryptGCM(current, strings.TrimPrefix(wrapped, "enc:v1:"))
	if err != nil || len(previous) != 32 {
		logFailure()
		return nil, currentErr
	}
	plain, err = appcrypto.DecryptGCM(previous, stored)
	if err != nil {
		logFailure()
		return nil, err
	}
	resealed, err := appcrypto.EncryptGCM(current, plain)
	if err != nil {
		return nil, err
	}
	if _, err := h.store.ServerDB.ExecContext(ctx, `UPDATE security_reports SET `+column+`=? WHERE tracking_id=? AND `+column+`=?`, resealed, trackingID, stored); err != nil {
		return nil, fmt.Errorf("re-encrypt security report value: %w", err)
	}
	return plain, nil
}

func securityReportFromDetail(report store.SecurityReportDetail) store.SecurityReport {
	return store.SecurityReport{
		TrackingID: report.TrackingID, Severity: report.Severity, Component: report.Component,
		Status: report.Status, BodyEncrypted: report.BodyEncrypted, BodyAlgorithm: report.BodyAlgorithm,
		ContactEncrypted: report.ContactEncrypted, CreditPreference: report.CreditPreference, CreditName: report.CreditName,
	}
}

// AdminSecurityReportUpdate advances the report state and records public thanks atomically.
func (h *AdminHandler) AdminSecurityReportUpdate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	id := chi.URLParam(r, "tracking_id")
	report, err := h.store.GetSecurityReport(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	status, severity, comment, date := r.FormValue("status"), r.FormValue("severity"), strings.TrimSpace(r.FormValue("researcher_comment")), r.FormValue("disclosure_date")
	if report.Comment != comment && jsonutil.SanitizeText(report.Comment, "message") == comment {
		comment = report.Comment
	}
	cveID := strings.TrimSpace(r.FormValue("cve_id"))
	researcherUpdate := strings.TrimSpace(r.FormValue("researcher_update"))
	if len([]rune(researcherUpdate)) > 5000 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
		return
	}
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4, "wont_fix": 5}
	if _, ok := order[status]; !ok || status != "wont_fix" && order[status] < order[report.Status] || status == "wont_fix" && report.Status == "disclosed" || len([]rune(comment)) > 2000 || !map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}[severity] || cveID != "" && !cveIdentifierPattern.MatchString(cveID) {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
		return
	}
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
			return
		}
	}
	var encryptedUpdate string
	var contactEmail string
	if researcherUpdate != "" {
		if report.ContactEncrypted == "" {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
			return
		}
		contactBytes, decErr := h.decryptSecurityReportValue(r.Context(), report.TrackingID, "contact_enc", report.ContactEncrypted)
		if decErr != nil {
			http.Error(w, i18n.Tr(r, "errors.maintenance_mode"), http.StatusServiceUnavailable)
			return
		}
		var contact struct {
			Email         string `json:"email"`
			ResearcherGPG string `json:"researcher_gpg"`
		}
		if json.Unmarshal(contactBytes, &contact) != nil || contact.Email == "" || strings.TrimSpace(contact.ResearcherGPG) == "" {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
			return
		}
		if h.emailService == nil || !h.emailService.SMTPConfigured() {
			http.Error(w, i18n.Tr(r, "errors.maintenance_mode"), http.StatusServiceUnavailable)
			return
		}
		encryptedUpdate, err = securitykey.EncryptForRecipient(r.Context(), contact.ResearcherGPG, []byte(researcherUpdate))
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusUnprocessableEntity)
			return
		}
		contactEmail = contact.Email
	}
	if err := h.store.UpdateSecurityReport(id, report.Status, status, severity, comment, date, cveID, report.CreditPreference, report.CreditName, time.Now().UTC().Format(time.RFC3339)); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if researcherUpdate != "" {
		if h.emailService != nil {
			if mailErr := h.emailService.SendEncryptedResearcherUpdate(contactEmail, id, encryptedUpdate); mailErr != nil {
				log.Printf("security.report_researcher_update_failed tracking_id=%s", id)
			}
		}
	} else if cveID != report.CVEID && cveID != "" {
		h.sendSecurityReportCVENotice(report, status, cveID)
	} else if status != report.Status {
		h.sendSecurityReportStatusNotice(report, status)
	}
	log.Printf("security.report_updated tracking_id=%s old_status=%s new_status=%s", id, report.Status, status)
	if err := h.auditService.RecordEvent(service.WithAuditSource(context.Background(), "web"), &admin.ID, "admin", "security.report_updated", "security_report:"+id, "old_status="+report.Status+" new_status="+status, r.RemoteAddr, r.UserAgent()); err != nil {
		log.Printf("security.report_update_audit_failed tracking_id=%s", id)
	}
	http.Redirect(w, r, "/server/"+h.adminPath+"/security/reports/"+id, http.StatusSeeOther)
}

func (h *AdminHandler) sendSecurityReportCVENotice(report store.SecurityReportDetail, status, cveID string) {
	if report.ContactEncrypted == "" || h.emailService == nil || !h.emailService.SMTPConfigured() {
		return
	}
	contactBytes, err := h.decryptSecurityReportValue(context.Background(), report.TrackingID, "contact_enc", report.ContactEncrypted)
	if err != nil {
		return
	}
	var contact struct {
		Email string `json:"email"`
	}
	if json.Unmarshal(contactBytes, &contact) != nil || contact.Email == "" {
		return
	}
	if err := h.emailService.SendSecurityCVENotice(contact.Email, report.TrackingID, status, cveID); err != nil {
		log.Printf("security.report_cve_notice_failed tracking_id=%s", report.TrackingID)
	}
}
