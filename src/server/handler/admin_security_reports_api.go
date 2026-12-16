package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

func (h *AdminHandler) APISecurityReports(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		adminWebMethodNotAllowed(w)
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && !validSecurityReportStatus(status) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid report status")
		return
	}
	page, perPage := 1, 25
	var err error
	if raw := r.URL.Query().Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
	}
	if err != nil || page < 1 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid page")
		return
	}
	if raw := r.URL.Query().Get("per_page"); raw != "" {
		perPage, err = strconv.Atoi(raw)
	}
	if err != nil || perPage < 1 || perPage > 100 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid per_page")
		return
	}
	reports, err := h.store.ListSecurityReports(status)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "REPORT_READ_FAILED", "Unable to read security reports")
		return
	}
	total := len(reports)
	start := total
	if page-1 <= total/perPage {
		start = (page - 1) * perPage
	}
	end := start + perPage
	if end > total {
		end = total
	}
	items := make([]map[string]string, 0, end-start)
	for _, report := range reports[start:end] {
		plain, decryptErr := h.decryptSecurityReport(securityReportFromDetail(report))
		if decryptErr != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "REPORT_DECRYPT_FAILED", "Unable to read security report summaries")
			return
		}
		var body struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(plain, &body) != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "REPORT_DECRYPT_FAILED", "Unable to read security report summaries")
			return
		}
		items = append(items, map[string]string{"tracking_id": report.TrackingID, "summary": body.Summary, "severity": report.Severity, "status": report.Status})
	}
	jsonAdminOK(w, map[string]any{"reports": items, "page": page, "per_page": perPage, "total": total})
}

func (h *AdminHandler) APISecurityReport(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "tracking_id")
	switch r.Method {
	case http.MethodGet:
		report, err := h.store.GetSecurityReport(id)
		if err != nil {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Security report not found")
			return
		}
		plain, err := h.decryptSecurityReport(securityReportFromDetail(report))
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "REPORT_DECRYPT_FAILED", "Unable to decrypt security report")
			return
		}
		var body map[string]any
		if json.Unmarshal(plain, &body) != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "REPORT_DECRYPT_FAILED", "Security report content is invalid")
			return
		}
		if err := h.auditService.RecordEvent(r.Context(), adminActorID(r), "admin", "security.report_viewed", "security_report:"+id, "", r.RemoteAddr, r.UserAgent()); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "AUDIT_FAILED", "Unable to audit security report access")
			return
		}
		jsonAdminOK(w, map[string]any{"tracking_id": report.TrackingID, "status": report.Status, "severity": report.Severity, "researcher_comment": report.Comment, "disclosure_date": report.DisclosureDate, "cve_id": report.CVEID, "body": body})
	case http.MethodPatch:
		h.apiUpdateSecurityReport(w, r, id)
	default:
		adminWebMethodNotAllowed(w)
	}
}

func (h *AdminHandler) apiUpdateSecurityReport(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Status            *string `json:"status"`
		Severity          *string `json:"severity"`
		ResearcherComment *string `json:"researcher_comment"`
		DisclosureDate    *string `json:"disclosure_date"`
		CVEID             *string `json:"cve_id"`
	}
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	if body.Status == nil && body.Severity == nil && body.ResearcherComment == nil && body.DisclosureDate == nil && body.CVEID == nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "At least one report field is required")
		return
	}
	report, err := h.store.GetSecurityReport(id)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Security report not found")
		return
	}
	status, severity, comment, disclosureDate, cveID := report.Status, report.Severity, report.Comment, report.DisclosureDate, report.CVEID
	if body.Status != nil {
		status = *body.Status
	}
	if body.Severity != nil {
		severity = *body.Severity
	}
	if body.ResearcherComment != nil {
		comment = strings.TrimSpace(*body.ResearcherComment)
	}
	if body.DisclosureDate != nil {
		disclosureDate = *body.DisclosureDate
	}
	if body.CVEID != nil {
		cveID = strings.TrimSpace(*body.CVEID)
	}
	if !validSecurityReportStatus(status) || report.Status == "disclosed" && status == "wont_fix" || securityReportStatusOrder(status) < securityReportStatusOrder(report.Status) || !map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}[severity] || len([]rune(comment)) > 2000 || cveID != "" && !cveIdentifierPattern.MatchString(cveID) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid or backward security report update")
		return
	}
	if disclosureDate != "" {
		if _, err := time.Parse("2006-01-02", disclosureDate); err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid disclosure date")
			return
		}
	}
	if err := h.store.UpdateSecurityReport(id, report.Status, status, severity, comment, disclosureDate, cveID, report.CreditPreference, report.CreditName, time.Now().UTC().Format(time.RFC3339)); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "REPORT_UPDATE_FAILED", "Unable to update security report")
		return
	}
	if cveID != report.CVEID && cveID != "" {
		h.sendSecurityReportCVENotice(report, status, cveID)
	} else if status != report.Status {
		h.sendSecurityReportStatusNotice(report, status)
	}
	actorID := adminActorID(r)
	if err := h.auditService.RecordEvent(service.WithAuditSource(context.Background(), "api"), actorID, "admin", "security.report_updated", "security_report:"+id, "old_status="+report.Status+" new_status="+status, r.RemoteAddr, r.UserAgent()); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "AUDIT_FAILED", "Report updated but the audit event failed")
		return
	}
	jsonAdminOK(w, map[string]string{"tracking_id": id, "status": status, "severity": severity, "cve_id": cveID})
}

func (h *AdminHandler) sendSecurityReportStatusNotice(report store.SecurityReportDetail, status string) {
	if report.ContactEncrypted == "" || h.emailService == nil || !h.emailService.SMTPConfigured() {
		return
	}
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return
	}
	contactBytes, err := appcrypto.DecryptGCM(key, report.ContactEncrypted)
	if err != nil {
		return
	}
	var contact struct {
		Email string `json:"email"`
	}
	if json.Unmarshal(contactBytes, &contact) != nil {
		return
	}
	if _, err := mail.ParseAddress(contact.Email); err == nil {
		_ = h.emailService.SendSecurityStatusUpdate(contact.Email, report.TrackingID, status)
	}
}

func validSecurityReportStatus(status string) bool {
	return status == "received" || status == "triaged" || status == "confirmed" || status == "patching" || status == "disclosed" || status == "wont_fix"
}

func securityReportStatusOrder(status string) int {
	for index, candidate := range []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"} {
		if status == candidate {
			return index
		}
	}
	return -1
}
