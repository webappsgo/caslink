package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) APIComplianceStatus(w http.ResponseWriter, r *http.Request) {
	evidence := service.ConfigComplianceEvidence(*h.cfg)
	if h.auditService != nil {
		for _, standard := range complianceStandards {
			for _, requirement := range []string{"Audit trail", "Audit logging"} {
				id := service.ComplianceControlID(standard.name, requirement)
				evidence[id] = service.ComplianceEvidence{Status: "pass", Source: "append-only audit log", Class: "available", Remediation: "/server/" + h.adminPath + "/logs/audit"}
			}
		}
	}
	assessment, err := service.AssessCompliance(*h.cfg, evidence)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "COMPLIANCE_ASSESSMENT_FAILED", i18n.Tr(r, "admin.compliance_dashboard.assessment_unavailable"))
		return
	}
	jsonAdminOK(w, assessment)
}

func (h *AdminHandler) APIComplianceReport(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var input struct {
			Standard string `json:"standard"`
		}
		if err := decoder.Decode(&input); err != nil && err != io.EOF {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		id, err := h.complianceReports.Create(r.Context(), input.Standard, *h.cfg)
		if err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_STANDARD", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		h.recordAudit(r, adminActorID(r), "compliance.report_generated", id, "standard="+input.Standard)
		_ = writeIndentedJSON(w, http.StatusAccepted, APIResponse{OK: true, Data: map[string]any{"report_id": id}})
	case http.MethodGet:
		report, err := h.complianceReports.Get(r.Context(), chi.URLParam(r, "report_id"))
		if errors.Is(err, sql.ErrNoRows) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "errors.not_found"))
			return
		}
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "REPORT_READ_FAILED", i18n.Tr(r, "admin.compliance_dashboard.unavailable"))
			return
		}
		if report.Status == "queued" {
			_ = writeIndentedJSON(w, http.StatusAccepted, APIResponse{OK: true, Data: map[string]any{"report_id": report.ID, "status": report.Status}})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(report.Snapshot)
	default:
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
	}
}

type complianceStandard struct {
	Name    string `json:"standard"`
	Enabled bool   `json:"enabled"`
}

var complianceStandards = []struct {
	name string
	key  string
}{
	{name: "gdpr", key: "GDPR"},
	{name: "ccpa", key: "CCPA"},
	{name: "hipaa", key: "HIPAA"},
	{name: "soc2", key: "SOC2"},
	{name: "pci_dss", key: "PCIDSS"},
	{name: "iso27001", key: "ISO27001"},
	{name: "fedramp", key: "FedRAMP"},
	{name: "lgpd", key: "LGPD"},
	{name: "pipeda", key: "PIPEDA"},
	{name: "appi", key: "APPI"},
	{name: "pdpa", key: "PDPA"},
}

func (h *AdminHandler) APIComplianceStandards(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, map[string]any{"standards": h.complianceStandardStates()})
	case http.MethodPatch:
		h.updateComplianceStandard(w, r)
	default:
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
	}
}

// APIComplianceAudit returns the append-only compliance event stream.
func (h *AdminHandler) APIComplianceAudit(w http.ResponseWriter, r *http.Request) {
	if h.auditService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", i18n.Tr(r, "admin_config.audit_unavailable"))
		return
	}
	query := r.URL.Query()
	for _, name := range []string{"cursor", "limit", "event_type", "from", "to"} {
		if len(query[name]) > 1 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
	}
	limit := 50
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		limit = parsed
	}
	filter := service.ComplianceAuditFilter{Cursor: query.Get("cursor"), Limit: limit, EventType: query.Get("event_type")}
	if raw := query.Get("from"); raw != "" {
		value, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		filter.From = &value
	}
	if raw := query.Get("to"); raw != "" {
		value, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
			return
		}
		filter.To = &value
	}
	if filter.From != nil && filter.To != nil && filter.From.After(*filter.To) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	page, err := h.auditService.ListComplianceEventsCursor(r.Context(), filter)
	if err != nil {
		if errors.Is(err, service.ErrInvalidComplianceAuditFilter) {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "admin_config.invalid_request"))
		} else {
			jsonAdminErr(w, http.StatusInternalServerError, "AUDIT_READ_FAILED", i18n.Tr(r, "admin_config.audit_unavailable"))
		}
		return
	}
	items := make([]map[string]any, 0, len(page.Entries))
	for _, entry := range page.Entries {
		actor := map[string]any{"type": entry.UserType}
		if entry.UserID != nil {
			actor["id"] = *entry.UserID
		}
		items = append(items, map[string]any{
			"id": entry.ID, "actor": actor, "event": entry.Action,
			"timestamp": entry.CreatedAt, "source_ip": entry.IPAddress,
			"user_agent": entry.UserAgent,
		})
	}
	_ = writeIndentedJSON(w, http.StatusOK, APIResponse{
		OK: true, Data: map[string]any{"events": items},
		Pagination: &Pagination{Limit: limit, Cursor: page.NextCursor, HasMore: &page.HasMore},
	})
}

func (h *AdminHandler) complianceStandardStates() []complianceStandard {
	state := h.cfg.Server.Compliance
	result := make([]complianceStandard, 0, len(complianceStandards))
	for _, standard := range complianceStandards {
		result = append(result, complianceStandard{Name: standard.name, Enabled: complianceStandardEnabled(state, standard.key)})
	}
	return result
}

func (h *AdminHandler) updateComplianceStandard(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		Standard string `json:"standard"`
		Enabled  *bool  `json:"enabled"`
	}
	if decoder.Decode(&input) != nil || input.Enabled == nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	var selected *struct {
		name string
		key  string
	}
	for i := range complianceStandards {
		if complianceStandards[i].name == input.Standard {
			selected = &complianceStandards[i]
			break
		}
	}
	if selected == nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	previous := complianceStandardEnabled(h.cfg.Server.Compliance, selected.key)
	if previous == *input.Enabled {
		jsonAdminOK(w, map[string]any{"standards": h.complianceStandardStates()})
		return
	}
	if err := config.SetDropInValue(h.configDir, "privacy.yml", []string{"server", "compliance", selected.name}, *input.Enabled); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	setComplianceStandard(&h.cfg.Server.Compliance, selected.key, *input.Enabled)
	action := "compliance.standard_disabled"
	if *input.Enabled {
		action = "compliance.standard_enabled"
	}
	h.recordAudit(r, adminActorID(r), action, selected.name, "enabled="+boolText(previous)+"->"+boolText(*input.Enabled))
	jsonAdminOK(w, map[string]any{"standards": h.complianceStandardStates()})
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func complianceStandardEnabled(state config.ComplianceConfig, key string) bool {
	switch key {
	case "GDPR":
		return state.GDPR
	case "CCPA":
		return state.CCPA
	case "HIPAA":
		return state.HIPAA
	case "SOC2":
		return state.SOC2
	case "PCIDSS":
		return state.PCIDSS
	case "ISO27001":
		return state.ISO27001
	case "FedRAMP":
		return state.FedRAMP
	case "LGPD":
		return state.LGPD
	case "PIPEDA":
		return state.PIPEDA
	case "APPI":
		return state.APPI
	case "PDPA":
		return state.PDPA
	default:
		return false
	}
}

func setComplianceStandard(state *config.ComplianceConfig, key string, enabled bool) {
	switch key {
	case "GDPR":
		state.GDPR = enabled
	case "CCPA":
		state.CCPA = enabled
	case "HIPAA":
		state.HIPAA = enabled
	case "SOC2":
		state.SOC2 = enabled
	case "PCIDSS":
		state.PCIDSS = enabled
	case "ISO27001":
		state.ISO27001 = enabled
	case "FedRAMP":
		state.FedRAMP = enabled
	case "LGPD":
		state.LGPD = enabled
	case "PIPEDA":
		state.PIPEDA = enabled
	case "APPI":
		state.APPI = enabled
	case "PDPA":
		state.PDPA = enabled
	}
}
