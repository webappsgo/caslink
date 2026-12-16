package handler

import (
	"database/sql"
	"net/http"
	"regexp"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
)

var complianceReportIDPattern = regexp.MustCompile(`^cr_[a-f0-9]{32}$`)

func (h *AdminHandler) AdminComplianceReportCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
		return
	}
	standards := r.PostForm["standard"]
	if len(standards) != 1 {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	id, err := h.complianceReports.Create(r.Context(), standards[0], *h.cfg)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	h.recordAudit(r, adminActorID(r), "compliance.report_generated", id, "standard="+standards[0])
	http.Redirect(w, r, h.basePath()+"/compliance?report_generated=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminComplianceReportDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "report_id")
	if !complianceReportIDPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	report, err := h.complianceReports.Get(r.Context(), id)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.compliance_dashboard.unavailable"), http.StatusInternalServerError)
		return
	}
	if report.Status != "ready" {
		w.Header().Set("Retry-After", "2")
		http.Error(w, i18n.Tr(r, "admin.compliance_dashboard.report_pending"), http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="compliance-report-`+id+`.json"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(report.Snapshot)
}
