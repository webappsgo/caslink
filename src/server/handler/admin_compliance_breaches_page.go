package handler

import (
	"bytes"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

type breachPageView struct {
	Title, CSRF, Action, ID, Status, Severity, Type, Summary, Description, Occurred, Discovered, DetectionMethod, AffectedData, AffectedCount, Containment string
	Breaches                                                                                                                                               []breachPageRow
	Breach                                                                                                                                                 breachDetailView
	Events                                                                                                                                                 []breachEventView
	Actions                                                                                                                                                map[string]string
	AffectedCountValue                                                                                                                                     int
	NotificationCounts                                                                                                                                     service.BreachNotificationCounts
	Error                                                                                                                                                  string
	Investigate, Contain, Notify, Resolve, Save                                                                                                            string
	Text                                                                                                                                                   map[string]string
}

type breachPageRow struct {
	ID, Status, Severity, Discovered string
}

type breachDetailView struct {
	Summary, Description, Status, AffectedData, Containment, RootCause, Remediation string
}

type breachEventView struct {
	CreatedAt, Event, OldStatus, NewStatus string
}

const complianceBreachesTemplate = `
<div class="admin-page"><header class="page-header"><h1 class="page-title">{{.Title}}</h1></header>
{{if .Error}}<p class="status status-error" role="alert">{{.Error}}</p>{{end}}
<section class="section-card" id="breach-report"><h2>{{index .Text "report"}}</h2><form method="post" action="{{.Action}}">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label>{{index .Text "severity"}}<select name="severity" required><option value="critical">{{index .Text "critical"}}</option><option value="high">{{index .Text "high"}}</option><option value="medium">{{index .Text "medium"}}</option><option value="low">{{index .Text "low"}}</option></select></label>
<label>{{index .Text "type"}}<input name="type" maxlength="120" required></label>
<label>{{index .Text "summary"}}<input name="summary" maxlength="500" required></label>
<label>{{index .Text "description"}}<textarea name="description" maxlength="10000" required></textarea></label>
<label>{{index .Text "affected_data"}}<input name="affected_data" maxlength="2400" required></label>
<label>{{index .Text "detection_method"}}<select name="detection_method" required><option value="automated">{{index .Text "automated"}}</option><option value="manual">{{index .Text "manual"}}</option><option value="external">{{index .Text "external_report"}}</option></select></label>
<label>{{index .Text "occurred_at"}}<input type="datetime-local" name="occurred_at" required></label>
<label>{{index .Text "discovered_at"}}<input type="datetime-local" name="discovered_at" required></label>
<label>{{index .Text "affected_count"}}<input type="number" name="affected_count" min="0"></label>
<label>{{index .Text "containment_notes"}}<textarea name="containment" maxlength="5000"></textarea></label>
<button class="btn btn-primary" type="submit">{{.Save}}</button></form></section>
<section class="section-card"><h2>{{index .Text "breaches"}}</h2>{{if .Breaches}}<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">{{index .Text "id"}}</th><th scope="col">{{index .Text "status"}}</th><th scope="col">{{index .Text "severity"}}</th><th scope="col">{{index .Text "discovered"}}</th></tr></thead><tbody>{{range .Breaches}}<tr><th scope="row"><a href="{{$.Action}}/{{.ID}}">{{.ID}}</a></th><td>{{.Status}}</td><td>{{.Severity}}</td><td>{{.Discovered}}</td></tr>{{end}}</tbody></table></div>{{else}}<div class="empty-state" aria-labelledby="compliance-breaches-empty-title"><svg class="empty-state-icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path fill="currentColor" d="M12 2 2 21h20L12 2zm0 5.2 6.1 11.3H5.9L12 7.2zm-1 3.3v4h2v-4h-2zm0 5v2h2v-2h-2z"/></svg><h3 class="empty-state-title" id="compliance-breaches-empty-title">{{index .Text "empty_title"}}</h3><p class="empty-state-message">{{index .Text "empty_message"}}</p><a class="btn btn-secondary" href="#breach-report">{{index .Text "report"}}</a></div>{{end}}</section>
</div>`

const complianceBreachDetailTemplate = `
<div class="admin-page"><header class="page-header"><h1 class="page-title">{{.Title}}</h1></header>
<section class="section-card"><h2>{{.Breach.Summary}}</h2><p>{{index .Text "status"}}: {{.Status}} · {{index .Text "severity"}}: {{.Severity}}</p><p>{{.Breach.Description}}</p><p>{{index .Text "occurred"}}: {{.Occurred}} · {{index .Text "discovered"}}: {{.Discovered}}</p><p>{{index .Text "affected_estimate"}}: {{.AffectedCountValue}} · {{index .Text "categories"}}: {{.Breach.AffectedData}}</p><p>{{index .Text "notifications_queued"}}: {{.NotificationCounts.Queued}}; {{index .Text "notifications_sent"}}: {{.NotificationCounts.Sent}}; {{index .Text "notifications_failed"}}: {{.NotificationCounts.Failed}}</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>{{index .Text "containment_notes"}}<textarea name="containment" maxlength="4000">{{.Breach.Containment}}</textarea></label><label>{{index .Text "root_cause"}}<textarea name="root_cause" maxlength="4000">{{.Breach.RootCause}}</textarea></label><label>{{index .Text "remediation"}}<textarea name="remediation" maxlength="4000">{{.Breach.Remediation}}</textarea></label><label>{{index .Text "status"}}<select name="status"><option value="{{.Breach.Status}}">{{.Status}}</option><option value="investigating">{{index .Text "investigating"}}</option><option value="contained">{{index .Text "contained"}}</option><option value="notifying">{{index .Text "notifying"}}</option><option value="remediated">{{index .Text "remediated"}}</option><option value="resolved">{{index .Text "resolved"}}</option></select></label><button class="btn btn-primary" type="submit">{{.Save}}</button></form>
<nav aria-label="{{index .Text "breach_actions"}}">{{range $action,$label:=.Actions}}<form method="post" action="{{$.Action}}/{{$action}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit">{{$label}}</button></form>{{end}}</nav></section>
<section class="section-card"><h2>{{index .Text "timeline"}}</h2><ol>{{range .Events}}<li>{{.CreatedAt}} — {{.Event}} {{.OldStatus}} → {{.NewStatus}}</li>{{end}}</ol></section></div>`

func complianceBreachText(r *http.Request) map[string]string {
	keys := []string{"report", "severity", "critical", "high", "medium", "low", "type", "summary", "description", "affected_data", "detection_method", "automated", "manual", "external_report", "occurred_at", "discovered_at", "affected_count", "containment_notes", "save", "breaches", "empty_title", "empty_message", "id", "status", "discovered", "occurred", "affected_estimate", "categories", "notifications_queued", "notifications_sent", "notifications_failed", "root_cause", "remediation", "investigating", "contained", "notifying", "remediated", "resolved", "breach_actions", "timeline", "title", "detail_title", "investigate_title", "save_changes", "action_investigate", "action_contain", "action_notify", "action_resolve", "status_detected", "status_open", "status_investigating", "status_contained", "status_notifying", "status_remediated", "status_resolved", "severity_critical", "severity_high", "severity_medium", "severity_low"}
	text := make(map[string]string, len(keys))
	for _, key := range keys {
		text[key] = i18n.Tr(r, "admin.compliance_breaches."+key)
	}
	return text
}

func renderBreachPage(name, source string, view breachPageView) (template.HTML, error) {
	parsed, err := template.New(name).Parse(source)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err = parsed.Execute(&out, view); err != nil {
		return "", err
	}
	return template.HTML(out.String()), nil
}

func (h *AdminHandler) AdminComplianceBreaches(w http.ResponseWriter, r *http.Request) {
	items, err := h.breachService.List(r.Context())
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), 500)
		return
	}
	text := complianceBreachText(r)
	rows := make([]breachPageRow, 0, len(items))
	for _, item := range items {
		rows = append(rows, breachPageRow{ID: item.ID, Status: text["status_"+string(item.Status)], Severity: text["severity_"+item.Severity], Discovered: requestTimestamp(r, item.DiscoveredAt)})
	}
	view := breachPageView{Title: text["title"], CSRF: csrfTokenFromRequest(r), Action: h.basePath() + "/compliance/breaches", Breaches: rows, Save: text["report"], Text: text}
	content, err := renderBreachPage("compliance-breaches", complianceBreachesTemplate, view)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), 500)
		return
	}
	h.adminLayout(w, r, view.Title, "/compliance/breaches", content, "", "")
}

func (h *AdminHandler) AdminComplianceBreachCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), 400)
		return
	}
	parseUTCForm := func(value string) (time.Time, error) {
		return time.ParseInLocation("2006-01-02T15:04", value, time.UTC)
	}
	occurred, e1 := parseUTCForm(r.FormValue("occurred_at"))
	discovered, e2 := parseUTCForm(r.FormValue("discovered_at"))
	count := 0
	var err error
	if r.FormValue("affected_count") != "" {
		count, err = strconv.Atoi(r.FormValue("affected_count"))
	}
	categories := strings.Split(r.FormValue("affected_data"), ",")
	for i := range categories {
		categories[i] = strings.TrimSpace(categories[i])
	}
	actorID := adminActorID(r)
	actor := "system"
	if actorID != nil {
		actor = strconv.FormatInt(*actorID, 10)
	}
	if e1 != nil || e2 != nil || err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	item, err := h.breachService.Create(r.Context(), service.BreachCreate{Severity: r.FormValue("severity"), Type: r.FormValue("type"), Summary: r.FormValue("summary"), Description: r.FormValue("description"), OccurredAt: occurred, DiscoveredAt: discovered, DetectedBy: actor, DetectionMethod: r.FormValue("detection_method"), AffectedData: categories, AffectedCount: count, Compliance: h.cfg.Server.Compliance, Containment: r.FormValue("containment")}, actorID, actor, realClientIP(r), r.UserAgent())
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	h.sendBreachAdminAlert(r, item)
	http.Redirect(w, r, h.basePath()+"/compliance/breaches/"+item.ID, http.StatusSeeOther)
}

func (h *AdminHandler) AdminComplianceBreach(w http.ResponseWriter, r *http.Request) {
	h.renderAdminComplianceBreach(w, r, false)
}
func (h *AdminHandler) AdminComplianceBreachInvestigate(w http.ResponseWriter, r *http.Request) {
	h.renderAdminComplianceBreach(w, r, true)
}
func (h *AdminHandler) renderAdminComplianceBreach(w http.ResponseWriter, r *http.Request, investigate bool) {
	id := chi.URLParam(r, "breach_id")
	item, err := h.breachService.Get(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	count, _, notifications, err := h.breachService.Affected(r.Context(), id)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), 500)
		return
	}
	action := h.basePath() + "/compliance/breaches/" + id
	text := complianceBreachText(r)
	safe := func(value string) string { return jsonutil.SanitizeText(value, "") }
	affectedData := make([]string, 0, len(item.AffectedData))
	for _, value := range item.AffectedData {
		affectedData = append(affectedData, safe(value))
	}
	events := make([]breachEventView, 0, len(item.Timeline))
	for _, event := range item.Timeline {
		events = append(events, breachEventView{CreatedAt: requestTimestamp(r, event.CreatedAt), Event: safe(event.Event), OldStatus: safe(string(event.OldStatus)), NewStatus: safe(string(event.NewStatus))})
	}
	view := breachPageView{Title: text["detail_title"], Status: text["status_"+string(item.Status)], Severity: text["severity_"+item.Severity], Occurred: requestTimestamp(r, item.OccurredAt), Discovered: requestTimestamp(r, item.DiscoveredAt), CSRF: csrfTokenFromRequest(r), Action: action, Breach: breachDetailView{Summary: safe(item.Summary), Description: safe(item.Description), Status: safe(string(item.Status)), AffectedData: strings.Join(affectedData, ", "), Containment: safe(item.Containment), RootCause: safe(item.RootCause), Remediation: safe(item.Remediation)}, Events: events, AffectedCountValue: count, NotificationCounts: notifications, Save: text["save_changes"], Text: text, Actions: map[string]string{"investigate": text["action_investigate"], "contain": text["action_contain"], "notify": text["action_notify"], "resolve": text["action_resolve"]}}
	if investigate {
		view.Title = text["investigate_title"]
	}
	content, err := renderBreachPage("compliance-breach-detail", complianceBreachDetailTemplate, view)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), 500)
		return
	}
	h.adminLayout(w, r, view.Title, "/compliance/breaches", content, "", "")
}

func (h *AdminHandler) AdminComplianceBreachUpdate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), 400)
		return
	}
	id := chi.URLParam(r, "breach_id")
	var status *service.BreachStatus
	if raw := r.FormValue("status"); raw != "" {
		parsed := service.BreachStatus(raw)
		status = &parsed
	}
	var containment *string
	if _, ok := r.PostForm["containment"]; ok {
		value := r.FormValue("containment")
		containment = &value
	}
	var rootCause, remediation *string
	if _, ok := r.PostForm["root_cause"]; ok {
		value := r.FormValue("root_cause")
		rootCause = &value
	}
	if _, ok := r.PostForm["remediation"]; ok {
		value := r.FormValue("remediation")
		remediation = &value
	}
	actorID := adminActorID(r)
	actor := "system"
	if actorID != nil {
		actor = strconv.FormatInt(*actorID, 10)
	}
	_, err := h.breachService.Update(r.Context(), id, status, containment, rootCause, remediation, actorID, actor, realClientIP(r), r.UserAgent())
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, h.basePath()+"/compliance/breaches/"+id, http.StatusSeeOther)
}

func (h *AdminHandler) AdminComplianceBreachAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "breach_id")
	action := chi.URLParam(r, "action")
	var next service.BreachStatus
	switch action {
	case "investigate":
		next = service.BreachInvestigating
	case "contain":
		next = service.BreachContained
	case "notify":
		next = service.BreachNotifying
	case "resolve":
		next = service.BreachResolved
	default:
		http.NotFound(w, r)
		return
	}
	actorID := adminActorID(r)
	actor := "system"
	if actorID != nil {
		actor = strconv.FormatInt(*actorID, 10)
	}
	if action == "notify" {
		if _, err := h.breachService.QueueRecipients(r.Context(), id); err != nil {
			writeBreachServiceError(w, err)
			return
		}
	}
	if _, err := h.breachService.Update(r.Context(), id, &next, nil, nil, nil, actorID, actor, realClientIP(r), r.UserAgent()); err != nil {
		writeBreachServiceError(w, err)
		return
	}
	if action == "notify" {
		counts, err := h.processBreachNotifications(r.Context(), id)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		if h.auditService != nil {
			snapshot := counts.Queued + counts.Sent + counts.Failed
			h.recordAudit(r, actorID, "compliance.breach_notifications_queued", id,
				"snapshot_size="+strconv.Itoa(snapshot)+" queued="+strconv.Itoa(counts.Queued)+" sent="+strconv.Itoa(counts.Sent)+" failed="+strconv.Itoa(counts.Failed))
		}
	}
	http.Redirect(w, r, h.basePath()+"/compliance/breaches/"+id, http.StatusSeeOther)
}
