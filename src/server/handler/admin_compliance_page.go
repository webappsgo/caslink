package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

type complianceDashboardCopy struct {
	Title                    string
	Description              string
	StandardsHeading         string
	StandardColumn           string
	StateColumn              string
	ActionsColumn            string
	ScoreColumn              string
	PassColumn               string
	PartialColumn            string
	FailColumn               string
	Enabled                  string
	Disabled                 string
	EnableAction             string
	DisableAction            string
	NotAssessed              string
	AssessmentNotice         string
	IssuesHeading            string
	FindingIDColumn          string
	SeverityColumn           string
	EvidenceColumn           string
	RemediationColumn        string
	NoFindings               string
	RequestsHeading          string
	RequestTypeColumn        string
	RequestStateColumn       string
	RequestedColumn          string
	NoRequests               string
	BreachesHeading          string
	BreachColumn             string
	BreachStateColumn        string
	DetectedColumn           string
	NoBreaches               string
	ReportsHeading           string
	ReportTypeColumn         string
	GeneratedColumn          string
	ReportSizeColumn         string
	DownloadColumn           string
	Download                 string
	GenerateReport           string
	ReportBreach             string
	ReportAll                string
	NoReports                string
	UpcomingHeading          string
	UpcomingEventColumn      string
	DueColumn                string
	DetailsColumn            string
	NoUpcoming               string
	Unavailable              string
	SeverityHigh             string
	SeverityMedium           string
	SeverityLow              string
	StatusPass               string
	StatusPartial            string
	StatusFail               string
	StatusQueued             string
	StatusProcessing         string
	StatusReady              string
	StatusFailed             string
	StatusCompleted          string
	StatusOpen               string
	StatusResolved           string
	StatusAvailable          string
	StatusUnavailable        string
	ScoreAccessibleLabel     string
	LongIdentifierAccessible string
}

type complianceDashboardStandard struct {
	Name     string
	Enabled  bool
	Score    *int
	Pass     string
	Partial  string
	Fail     string
	Findings []complianceDashboardFinding
}

type complianceDashboardFinding struct {
	ID          string
	Severity    string
	Evidence    string
	Remediation string
}

type complianceDashboardRequest struct {
	ID          string
	Kind        string
	Status      string
	RequestedAt string
}

type complianceDashboardBreach struct {
	ID        string
	URL       string
	Status    string
	Detected  string
	UpdatedAt string
}

type complianceDashboardReport struct {
	Type        string
	GeneratedAt string
	Size        string
	DownloadURL string
}

type complianceDashboardUpcoming struct {
	Title       string
	DueAt       string
	Description string
}

type complianceDashboardView struct {
	Copy            complianceDashboardCopy
	FormAction      string
	ReportAction    string
	CSRFToken       string
	Standards       []complianceDashboardStandard
	Findings        []complianceDashboardFinding
	Requests        []complianceDashboardRequest
	Breaches        []complianceDashboardBreach
	Reports         []complianceDashboardReport
	Upcoming        []complianceDashboardUpcoming
	AssessmentReady bool
	RequestsReady   bool
	BreachesReady   bool
	BreachCreateURL string
	ReportsReady    bool
	UpcomingReady   bool
}

const complianceDashboardTemplate = `
<div class="admin-page compliance-dashboard">
  <header class="admin-page-header">
    <h1>{{.Copy.Title}}</h1>
    <p>{{.Copy.Description}}</p>
  </header>

  <section class="section-card" aria-labelledby="compliance-standards-heading">
    <h2 id="compliance-standards-heading">{{.Copy.StandardsHeading}}</h2>
    {{if .AssessmentReady}}
    <div class="table-wrapper">
      <table class="table">
        <caption class="visually-hidden">{{.Copy.StandardsHeading}}</caption>
        <thead><tr><th scope="col">{{.Copy.StandardColumn}}</th><th scope="col">{{.Copy.StateColumn}}</th><th scope="col">{{.Copy.ScoreColumn}}</th><th scope="col">{{.Copy.PassColumn}}</th><th scope="col">{{.Copy.PartialColumn}}</th><th scope="col">{{.Copy.FailColumn}}</th><th scope="col">{{.Copy.ActionsColumn}}</th></tr></thead>
        <tbody>
        {{range .Standards}}
          <tr>
            <th scope="row">{{.Name}}</th>
            <td>{{if .Enabled}}{{$.Copy.Enabled}}{{else}}{{$.Copy.Disabled}}{{end}}</td>
            <td>{{if not .Enabled}}—{{else if .Score}}<label class="visually-hidden">{{$.Copy.ScoreAccessibleLabel}} {{.Name}}</label><progress max="100" value="{{.Score}}">{{.Score}}%</progress> {{.Score}}%{{else}}{{$.Copy.NotAssessed}}{{end}}</td>
            <td>{{.Pass}}</td><td>{{.Partial}}</td><td>{{.Fail}}</td>
            <td><form method="post" action="{{$.FormAction}}"><input type="hidden" name="csrf_token" value="{{$.CSRFToken}}"><input type="hidden" name="standard" value="{{.Name}}"><input type="hidden" name="enabled" value="{{if .Enabled}}false{{else}}true{{end}}"><button class="btn btn-secondary" type="submit">{{if .Enabled}}{{$.Copy.DisableAction}}{{else}}{{$.Copy.EnableAction}}{{end}}</button></form></td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <p class="status status-warning" role="status">{{.Copy.AssessmentNotice}}</p>
    <div class="table-wrapper">
      <table class="table">
        <caption class="visually-hidden">{{.Copy.StandardsHeading}}</caption>
        <thead><tr><th scope="col">{{.Copy.StandardColumn}}</th><th scope="col">{{.Copy.StateColumn}}</th><th scope="col">{{.Copy.ScoreColumn}}</th><th scope="col">{{.Copy.ActionsColumn}}</th></tr></thead>
        <tbody>{{range .Standards}}<tr><th scope="row">{{.Name}}</th><td>{{if .Enabled}}{{$.Copy.Enabled}}{{else}}{{$.Copy.Disabled}}{{end}}</td><td>{{if .Enabled}}{{$.Copy.NotAssessed}}{{else}}—{{end}}</td><td><form method="post" action="{{$.FormAction}}"><input type="hidden" name="csrf_token" value="{{$.CSRFToken}}"><input type="hidden" name="standard" value="{{.Name}}"><input type="hidden" name="enabled" value="{{if .Enabled}}false{{else}}true{{end}}"><button class="btn btn-secondary" type="submit">{{if .Enabled}}{{$.Copy.DisableAction}}{{else}}{{$.Copy.EnableAction}}{{end}}</button></form></td></tr>{{end}}</tbody>
      </table>
    </div>
    {{end}}
  </section>

  <section class="section-card" aria-labelledby="compliance-issues-heading">
    <h2 id="compliance-issues-heading">{{.Copy.IssuesHeading}}</h2>
    {{if not .AssessmentReady}}<p class="status status-warning" role="status">{{.Copy.Unavailable}}</p>
    {{else if not .Findings}}<p class="status status-ok" role="status">{{.Copy.NoFindings}}</p>
    {{else}}
    <div class="table-wrapper"><table class="table"><caption class="visually-hidden">{{.Copy.IssuesHeading}}</caption>
      <thead><tr><th scope="col">{{.Copy.FindingIDColumn}}</th><th scope="col">{{.Copy.SeverityColumn}}</th><th scope="col">{{.Copy.EvidenceColumn}}</th><th scope="col">{{.Copy.RemediationColumn}}</th></tr></thead>
      <tbody>{{range .Findings}}<tr><th scope="row" class="long-string">{{.ID}}</th><td>{{.Severity}}</td><td>{{.Evidence}}</td><td>{{.Remediation}}</td></tr>{{end}}</tbody>
    </table></div>
    {{end}}
  </section>

  <section class="section-card" aria-labelledby="compliance-requests-heading">
    <h2 id="compliance-requests-heading">{{.Copy.RequestsHeading}}</h2>
    {{if not .RequestsReady}}<p class="status status-warning" role="status">{{.Copy.Unavailable}}</p>
    {{else if not .Requests}}<p class="status status-info" role="status">{{.Copy.NoRequests}}</p>
    {{else}}
    <div class="table-wrapper"><table class="table"><caption class="visually-hidden">{{.Copy.RequestsHeading}}</caption>
      <thead><tr><th scope="col">{{.Copy.LongIdentifierAccessible}}</th><th scope="col">{{.Copy.RequestTypeColumn}}</th><th scope="col">{{.Copy.RequestStateColumn}}</th><th scope="col">{{.Copy.RequestedColumn}}</th></tr></thead>
      <tbody>{{range .Requests}}<tr><th scope="row" class="long-string">{{.ID}}</th><td>{{.Kind}}</td><td>{{.Status}}</td><td>{{.RequestedAt}}</td></tr>{{end}}</tbody>
    </table></div>
    {{end}}
  </section>

  <section class="section-card" aria-labelledby="compliance-breaches-heading">
    <h2 id="compliance-breaches-heading">{{.Copy.BreachesHeading}}</h2>
    <p><a class="btn btn-secondary" href="{{.BreachCreateURL}}">{{.Copy.ReportBreach}}</a></p>
    {{if not .BreachesReady}}<p class="status status-warning" role="status">{{.Copy.Unavailable}}</p>
    {{else if not .Breaches}}<p class="status status-info" role="status">{{.Copy.NoBreaches}}</p>
    {{else}}
    <div class="table-wrapper"><table class="table"><caption class="visually-hidden">{{.Copy.BreachesHeading}}</caption>
      <thead><tr><th scope="col">{{.Copy.BreachColumn}}</th><th scope="col">{{.Copy.BreachStateColumn}}</th><th scope="col">{{.Copy.DetectedColumn}}</th><th scope="col">{{.Copy.RequestedColumn}}</th></tr></thead>
      <tbody>{{range .Breaches}}<tr><th scope="row" class="long-string"><a href="{{.URL}}">{{.ID}}</a></th><td>{{.Status}}</td><td>{{.Detected}}</td><td>{{.UpdatedAt}}</td></tr>{{end}}</tbody>
    </table></div>
    {{end}}
  </section>

  <section class="section-card" aria-labelledby="compliance-reports-heading">
    <h2 id="compliance-reports-heading">{{.Copy.ReportsHeading}}</h2>
	<form method="post" action="{{.ReportAction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><label for="compliance-report-standard">{{.Copy.StandardColumn}}</label><select id="compliance-report-standard" name="standard"><option value="">{{$.Copy.ReportAll}}</option>{{range .Standards}}{{if .Enabled}}<option value="{{.Name}}">{{.Name}}</option>{{end}}{{end}}</select><button class="btn btn-primary" type="submit">{{.Copy.GenerateReport}}</button></form>
    {{if not .ReportsReady}}<p class="status status-warning" role="status">{{.Copy.Unavailable}}</p>
    {{else if not .Reports}}<p class="status status-info" role="status">{{.Copy.NoReports}}</p>
    {{else}}
    <div class="table-wrapper"><table class="table"><caption class="visually-hidden">{{.Copy.ReportsHeading}}</caption>
      <thead><tr><th scope="col">{{.Copy.ReportTypeColumn}}</th><th scope="col">{{.Copy.GeneratedColumn}}</th><th scope="col">{{.Copy.ReportSizeColumn}}</th><th scope="col">{{.Copy.DownloadColumn}}</th></tr></thead>
      <tbody>{{range .Reports}}<tr><th scope="row">{{.Type}}</th><td>{{.GeneratedAt}}</td><td>{{.Size}}</td><td>{{if .DownloadURL}}<a href="{{.DownloadURL}}">{{$.Copy.Download}}</a>{{else}}—{{end}}</td></tr>{{end}}</tbody>
    </table></div>
    {{end}}
  </section>

  <section class="section-card" aria-labelledby="compliance-upcoming-heading">
    <h2 id="compliance-upcoming-heading">{{.Copy.UpcomingHeading}}</h2>
    {{if not .UpcomingReady}}<p class="status status-warning" role="status">{{.Copy.Unavailable}}</p>
    {{else if not .Upcoming}}<p class="status status-info" role="status">{{.Copy.NoUpcoming}}</p>
    {{else}}
    <div class="table-wrapper"><table class="table"><caption class="visually-hidden">{{.Copy.UpcomingHeading}}</caption>
      <thead><tr><th scope="col">{{.Copy.UpcomingEventColumn}}</th><th scope="col">{{.Copy.DueColumn}}</th><th scope="col">{{.Copy.DetailsColumn}}</th></tr></thead>
      <tbody>{{range .Upcoming}}<tr><th scope="row">{{.Title}}</th><td>{{.DueAt}}</td><td>{{.Description}}</td></tr>{{end}}</tbody>
    </table></div>
    {{end}}
  </section>
</div>`

func renderComplianceDashboard(view complianceDashboardView) (template.HTML, error) {
	parsed, err := template.New("compliance-dashboard").Parse(complianceDashboardTemplate)
	if err != nil {
		return "", err
	}
	var output bytes.Buffer
	if err := parsed.Execute(&output, view); err != nil {
		return "", err
	}
	return template.HTML(output.String()), nil
}

func (h *AdminHandler) ConfigCompliance(w http.ResponseWriter, r *http.Request) {
	copy := complianceDashboardCopy{
		Title:                    i18n.Tr(r, "admin.compliance_dashboard.title"),
		Description:              i18n.Tr(r, "admin.compliance_dashboard.description"),
		StandardsHeading:         i18n.Tr(r, "admin.compliance_dashboard.standards"),
		StandardColumn:           i18n.Tr(r, "admin.compliance_dashboard.standard"),
		StateColumn:              i18n.Tr(r, "admin.compliance_dashboard.state"),
		ActionsColumn:            i18n.Tr(r, "common.actions"),
		ScoreColumn:              i18n.Tr(r, "admin.compliance_dashboard.score"),
		PassColumn:               i18n.Tr(r, "admin.compliance_dashboard.pass"),
		PartialColumn:            i18n.Tr(r, "admin.compliance_dashboard.partial"),
		FailColumn:               i18n.Tr(r, "admin.compliance_dashboard.fail"),
		Enabled:                  i18n.Tr(r, "common.enabled"),
		Disabled:                 i18n.Tr(r, "common.disabled"),
		EnableAction:             i18n.Tr(r, "common.enable"),
		DisableAction:            i18n.Tr(r, "admin_config.ui.disable"),
		NotAssessed:              i18n.Tr(r, "admin.compliance_dashboard.not_assessed"),
		AssessmentNotice:         i18n.Tr(r, "admin.compliance_dashboard.assessment_unavailable"),
		IssuesHeading:            i18n.Tr(r, "admin.compliance_dashboard.issues"),
		FindingIDColumn:          i18n.Tr(r, "admin.compliance_dashboard.control"),
		SeverityColumn:           i18n.Tr(r, "admin.compliance_dashboard.severity"),
		EvidenceColumn:           i18n.Tr(r, "admin.compliance_dashboard.evidence"),
		RemediationColumn:        i18n.Tr(r, "admin.compliance_dashboard.remediation"),
		NoFindings:               i18n.Tr(r, "admin.compliance_dashboard.no_findings"),
		RequestsHeading:          i18n.Tr(r, "admin.compliance_dashboard.data_requests"),
		RequestTypeColumn:        i18n.Tr(r, "admin.compliance_dashboard.request_type"),
		RequestStateColumn:       i18n.Tr(r, "admin.compliance_dashboard.request_status"),
		RequestedColumn:          i18n.Tr(r, "admin.compliance_dashboard.requested_at"),
		NoRequests:               i18n.Tr(r, "admin.compliance_dashboard.no_requests"),
		BreachesHeading:          i18n.Tr(r, "admin.compliance_dashboard.breaches"),
		BreachColumn:             i18n.Tr(r, "admin.compliance_dashboard.breach"),
		BreachStateColumn:        i18n.Tr(r, "admin.compliance_dashboard.breach_status"),
		DetectedColumn:           i18n.Tr(r, "admin.compliance_dashboard.detected_at"),
		NoBreaches:               i18n.Tr(r, "admin.compliance_dashboard.no_breaches"),
		ReportsHeading:           i18n.Tr(r, "admin.compliance_dashboard.reports"),
		ReportTypeColumn:         i18n.Tr(r, "admin.compliance_dashboard.report_type"),
		GeneratedColumn:          i18n.Tr(r, "admin.compliance_dashboard.generated_at"),
		ReportSizeColumn:         i18n.Tr(r, "admin.compliance_dashboard.size"),
		DownloadColumn:           i18n.Tr(r, "admin.compliance_dashboard.download"),
		Download:                 i18n.Tr(r, "admin.compliance_dashboard.download_link"),
		NoReports:                i18n.Tr(r, "admin.compliance_dashboard.no_reports"),
		UpcomingHeading:          i18n.Tr(r, "admin.compliance_dashboard.upcoming"),
		UpcomingEventColumn:      i18n.Tr(r, "admin.compliance_dashboard.event"),
		DueColumn:                i18n.Tr(r, "admin.compliance_dashboard.due_at"),
		DetailsColumn:            i18n.Tr(r, "admin.compliance_dashboard.details"),
		NoUpcoming:               i18n.Tr(r, "admin.compliance_dashboard.no_upcoming"),
		Unavailable:              i18n.Tr(r, "admin.compliance_dashboard.unavailable"),
		SeverityHigh:             i18n.Tr(r, "admin.compliance_dashboard.severity_high"),
		SeverityMedium:           i18n.Tr(r, "admin.compliance_dashboard.severity_medium"),
		ScoreAccessibleLabel:     i18n.Tr(r, "admin.compliance_dashboard.score_for"),
		LongIdentifierAccessible: i18n.Tr(r, "admin.compliance_dashboard.identifier"),
		GenerateReport:           i18n.Tr(r, "common.generate"),
		ReportBreach:             i18n.Tr(r, "admin.compliance_dashboard.report_breach"),
		ReportAll:                i18n.Tr(r, "common.all"),
	}
	standards := h.complianceStandardStates()
	view := complianceDashboardView{
		Copy:            copy,
		FormAction:      h.basePath() + "/compliance/standards",
		ReportAction:    h.basePath() + "/compliance/report",
		CSRFToken:       csrfTokenFromRequest(r),
		Standards:       make([]complianceDashboardStandard, 0, len(standards)),
		BreachCreateURL: h.basePath() + "/compliance/breaches",
	}
	lang := i18n.LangFromContext(r.Context())
	if assessment, err := service.AssessCompliance(*h.cfg, service.ConfigComplianceEvidence(*h.cfg)); err == nil {
		view.AssessmentReady = true
		for _, standard := range assessment.Results {
			view.Standards = append(view.Standards, complianceDashboardStandard{
				Name: standard.Standard, Enabled: standard.Enabled, Score: standard.Score,
				Pass:    commonformat.Count(lang, int64(standard.Pass)),
				Partial: commonformat.Count(lang, int64(standard.Partial)),
				Fail:    commonformat.Count(lang, int64(standard.Fail)),
			})
			for _, finding := range standard.Findings {
				severity := copy.SeverityMedium
				if finding.Severity == "high" {
					severity = copy.SeverityHigh
				}
				view.Findings = append(view.Findings, complianceDashboardFinding{
					ID: finding.ID, Severity: severity,
					Evidence: finding.Evidence, Remediation: finding.Remediation,
				})
			}
		}
	}
	if h.complianceReports != nil {
		if reports, err := h.complianceReports.List(r.Context()); err == nil {
			view.ReportsReady = true
			for _, report := range reports {
				var snapshot struct {
					Standards []string `json:"standards"`
				}
				if json.Unmarshal(report.Snapshot, &snapshot) != nil {
					continue
				}
				view.Reports = append(view.Reports, complianceDashboardReport{
					Type: strings.Join(snapshot.Standards, ", "), GeneratedAt: requestTimestamp(r, report.CreatedAt),
					Size: commonformat.Size(lang, uint64(len(report.Snapshot))), DownloadURL: h.basePath() + "/compliance/report/" + report.ID,
				})
			}
		}
	}
	if h.breachService != nil {
		if breaches, err := h.breachService.List(r.Context()); err == nil {
			view.BreachesReady = true
			for _, breach := range breaches {
				view.Breaches = append(view.Breaches, complianceDashboardBreach{
					ID: breach.ID, URL: h.basePath() + "/compliance/breaches/" + breach.ID,
					Status: string(breach.Status), Detected: requestTimestamp(r, breach.DiscoveredAt),
					UpdatedAt: requestTimestamp(r, breach.UpdatedAt),
				})
			}
		}
	}
	if !view.AssessmentReady {
		for _, standard := range standards {
			view.Standards = append(view.Standards, complianceDashboardStandard{Name: standard.Name, Enabled: standard.Enabled})
		}
	}
	view.RequestsReady = h.store != nil && h.loadCompliancePrivacyRequests(r, &view)
	content, err := renderComplianceDashboard(view)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.compliance_dashboard.render_failed"), http.StatusInternalServerError)
		return
	}
	h.adminLayout(w, r, copy.Title, "/compliance", content, "", "")
}

func (h *AdminHandler) loadCompliancePrivacyRequests(r *http.Request, view *complianceDashboardView) bool {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	rows, err := h.store.UsersDB.QueryContext(ctx, `SELECT id,kind,status,COALESCE(error_code,''),created_at FROM privacy_requests WHERE status IN ('queued','processing') ORDER BY created_at DESC,id DESC LIMIT 100`)
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	view.Requests = make([]complianceDashboardRequest, 0)
	for rows.Next() {
		var request complianceDashboardRequest
		var errorCode string
		var createdAt int64
		if err := rows.Scan(&request.ID, &request.Kind, &request.Status, &errorCode, &createdAt); err != nil {
			return false
		}
		if request.Kind == "delete" {
			request.Kind = "deletion"
		}
		if errorCode == "cleanup_failed" {
			request.Status += " (cleanup_failed)"
		}
		request.RequestedAt = requestTimestamp(r, time.Unix(createdAt, 0).UTC())
		view.Requests = append(view.Requests, request)
	}
	return rows.Err() == nil
}

func (h *AdminHandler) ConfigComplianceStandardSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
		return
	}
	standardValues := r.PostForm["standard"]
	enabledValues := r.PostForm["enabled"]
	if len(standardValues) != 1 || len(enabledValues) != 1 {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	standardName := standardValues[0]
	var enabled bool
	switch enabledValues[0] {
	case "true":
		enabled = true
	case "false":
	default:
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	var selected *struct {
		name string
		key  string
	}
	for i := range complianceStandards {
		if complianceStandards[i].name == standardName {
			selected = &complianceStandards[i]
			break
		}
	}
	if selected == nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	previous := complianceStandardEnabled(h.cfg.Server.Compliance, selected.key)
	if previous != enabled {
		if err := config.SetDropInValue(h.configDir, "privacy.yml", []string{"server", "compliance", selected.name}, enabled); err != nil {
			http.Error(w, i18n.Tr(r, "admin_config.save_failed"), http.StatusInternalServerError)
			return
		}
		setComplianceStandard(&h.cfg.Server.Compliance, selected.key, enabled)
		action := "compliance.standard_disabled"
		if enabled {
			action = "compliance.standard_enabled"
		}
		h.recordAudit(r, adminActorID(r), action, selected.name, "enabled="+boolText(previous)+"->"+boolText(enabled))
	}
	http.Redirect(w, r, h.basePath()+"/compliance", http.StatusSeeOther)
}
